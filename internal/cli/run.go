// Package cli implements WhatWeb's command-line interface without global state.
package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/geodata"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/output"
	"github.com/leebaird/WhatWeb/internal/scanner"
	"github.com/leebaird/WhatWeb/internal/target"
)

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, version string) (exitCode int) {
	fail := func(err error) int { _, _ = fmt.Fprintf(stderr, "whatweb: %s\n", safe(err.Error())); return 1 }
	opts, targets, err := parse(args, version)
	if err != nil {
		return fail(err)
	}
	if opts.help || opts.shortHelp {
		_, err := io.WriteString(stdout, helpText)
		if err != nil {
			return fail(err)
		}
		return 0
	}
	if opts.version {
		_, err := fmt.Fprintf(stdout, "WhatWeb version %s\n", version)
		if err != nil {
			return fail(err)
		}
		return 0
	}
	data, err := catalog.Bundled()
	if err != nil {
		return fail(err)
	}
	definitions, err := catalog.Select(data.Plugins, opts.plugins)
	if err != nil {
		return fail(err)
	}
	if opts.list || opts.showInfo || opts.dorks != "" {
		if err := showPlugins(stdout, definitions, opts); err != nil {
			return fail(err)
		}
		return 0
	}
	if opts.custom != "" {
		p, err := catalog.Inline(opts.custom)
		if err != nil {
			return fail(err)
		}
		definitions = append(definitions, p)
	}
	if opts.grep != "" {
		p, err := catalog.Grep(opts.grep)
		if err != nil {
			return fail(err)
		}
		definitions = append(definitions, p)
	}
	if len(targets) == 0 && opts.input == "" && !slices.ContainsFunc(opts.logs, func(log logOption) bool { return log.format == "sql-create" }) {
		return fail(errors.New("no targets selected; use --help for usage"))
	}
	if err := configureHTTP(&opts); err != nil {
		return fail(err)
	}
	engine, err := detector.New(definitions)
	if err != nil {
		return fail(err)
	}
	if opts.countryDatabase != "" {
		database, err := geodata.Load(opts.countryDatabase)
		if err != nil {
			return fail(err)
		}
		engine.SetCountryDatabase(database)
	}
	client, err := httpx.New(opts.http)
	if err != nil {
		return fail(err)
	}
	defer client.Close()
	defer func() {
		if err := client.SaveCookies(); err != nil {
			exitCode = fail(err)
		}
	}()
	scan, err := scanner.New(opts.scan, client, engine)
	if err != nil {
		return fail(err)
	}
	outputs := []*output.Writer{}
	files := []*os.File{}
	defer func() {
		for _, writer := range outputs {
			if err := writer.Close(); err != nil {
				exitCode = fail(err)
			}
		}
		for _, file := range files {
			if err := file.Close(); err != nil {
				exitCode = fail(err)
			}
		}
	}()
	config := requestConfig(opts)
	add := func(format string, destination io.Writer, color bool) error {
		writer, err := output.NewWriter(destination, output.Options{Format: format, Color: color, Sync: opts.sync, BufferSize: opts.buffer, Definitions: definitions, RequestConfig: config, Verbosity: opts.verbosity})
		if err != nil {
			return err
		}
		outputs = append(outputs, writer)
		return nil
	}
	color := opts.color == "always" || (opts.color == "auto" && isTerminal(stdout) && os.Getenv("NO_COLOR") == "")
	if !opts.quiet {
		format := "brief"
		if opts.verbosity > 0 {
			format = "verbose"
		}
		if err := add(format, stdout, color); err != nil {
			return fail(err)
		}
	}
	paths := make(map[string]bool)
	for _, log := range opts.logs {
		destination := stdout
		if log.path != "-" {
			if paths[log.path] {
				return fail(errors.New("multiple reports cannot share one file"))
			}
			paths[log.path] = true
			file, err := openReport(log.path, log.format)
			if err != nil {
				return fail(err)
			}
			files = append(files, file)
			destination = file
		}
		if err := add(log.format, destination, false); err != nil {
			return fail(err)
		}
	}
	var errorLog io.Writer
	if opts.errorFile != "" {
		if opts.errorFile == "-" {
			errorLog = stdout
		} else {
			file, err := openReport(opts.errorFile, "errors")
			if err != nil {
				return fail(err)
			}
			files = append(files, file)
			errorLog = file
		}
	}
	var mongo *output.Mongo
	if opts.mongo.Database != "" {
		mongo, err = output.NewMongo(ctx, opts.mongo)
		if err != nil {
			return fail(err)
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := mongo.Close(closeCtx); err != nil {
				exitCode = fail(err)
			}
		}()
	}
	var elastic *output.Elastic
	if opts.elastic {
		elastic, err = output.NewElastic(opts.elasticHost, opts.elasticIndex)
		if err != nil {
			return fail(err)
		}
		defer elastic.Close()
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	diagnostic := func(name, plugin string, err error) {
		message := safe(name)
		if plugin != "" {
			message += " [" + safe(plugin) + "]"
		}
		message += ": " + safe(err.Error()) + "\n"
		if !opts.noErrors {
			_, _ = io.WriteString(stderr, message)
		}
		if errorLog != nil {
			if _, writeErr := io.WriteString(errorLog, message); writeErr != nil {
				cancel(writeErr)
			}
		}
		if opts.debug {
			cancel(err)
		}
	}
	report := func(result scanner.Result) error {
		if opts.grep != "" && len(result.Matches["Grep"]) == 0 {
			return nil
		}
		for _, writer := range outputs {
			if err := writer.Write(result); err != nil {
				return err
			}
		}
		record := output.NewRecord(result.Target, result.Response.Status, result.Matches)
		record.RequestConfig = config
		if mongo != nil {
			if err := mongo.Write(ctx, record); err != nil {
				return err
			}
		}
		if elastic != nil {
			if err := elastic.Write(ctx, record); err != nil {
				return err
			}
		}
		return nil
	}
	if err := scan.Scan(ctx, expandInputs(ctx, targets, opts, stdin), report, diagnostic); err != nil {
		if errors.Is(err, context.Canceled) {
			return 130
		}
		return fail(err)
	}
	return 0
}

func configureHTTP(opts *options) error {
	headers := make(http.Header)
	headers.Set("User-Agent", opts.agent)
	for _, value := range opts.headers {
		name, text, ok := strings.Cut(value, ":")
		name = strings.TrimSpace(name)
		text = strings.TrimSpace(text)
		if !ok || !validHeaderName(name) || strings.ContainsAny(text, "\r\n\x00") {
			return errors.New("invalid --header; expected a field name and value separated by a colon")
		}
		headers.Set(name, text)
	}
	if opts.cookie != "" {
		if strings.ContainsAny(opts.cookie, "\r\n\x00") {
			return errors.New("invalid cookie")
		}
		headers.Set("Cookie", opts.cookie)
	}
	if opts.user != "" {
		user, password, ok := strings.Cut(opts.user, ":")
		if !ok {
			return errors.New("--user requires user:password")
		}
		headers.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+password)))
	}
	if opts.proxy != "" {
		proxy := opts.proxy
		if !strings.Contains(proxy, "://") {
			proxy = "http://" + proxy
		}
		u, err := url.Parse(proxy)
		if err != nil || u.Hostname() == "" {
			return errors.New("invalid proxy URL")
		}
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "8080")
		}
		if opts.proxyUser != "" {
			user, password, ok := strings.Cut(opts.proxyUser, ":")
			if !ok {
				return errors.New("--proxy-user requires user:password")
			}
			u.User = url.UserPassword(user, password)
		}
		opts.http.Proxy = u
	} else if opts.proxyUser != "" {
		return errors.New("--proxy-user requires --proxy")
	}
	if opts.clientCert != "" || opts.clientKey != "" {
		if opts.clientCert == "" || opts.clientKey == "" {
			return errors.New("--client-cert and --client-key must be supplied together")
		}
		pair, err := httpx.LoadCertificate(opts.clientCert, opts.clientKey, opts.clientPass)
		if err != nil {
			return err
		}
		opts.http.Certificate = &pair
	} else if opts.clientPass != "" {
		return errors.New("--client-key-pass requires --client-key")
	}
	opts.scan.Header = headers
	return nil
}
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)
		if c > 127 || !valid {
			return false
		}
	}
	return true
}
func requestConfig(opts options) map[string]any {
	config := make(map[string]any)
	if opts.http.Proxy != nil {
		port, _ := strconv.Atoi(opts.http.Proxy.Port())
		config["proxy"] = map[string]any{"proxy_host": opts.http.Proxy.Hostname(), "proxy_port": port}
	}
	if len(opts.scan.Header) > 0 {
		headers := make(map[string]string)
		for name := range opts.scan.Header {
			// Custom header names may carry secrets; retain values only for standard
			// content negotiation. The scanner still sends every configured header.
			switch strings.ToLower(name) {
			case "user-agent", "accept", "accept-language", "accept-encoding", "content-type":
				headers[name] = opts.scan.Header.Get(name)
			default:
				headers[name] = "[REDACTED]"
			}
		}
		config["headers"] = headers
	}
	return config
}
func expandInputs(ctx context.Context, targets []string, opts options, stdin io.Reader) iter.Seq2[target.Target, error] {
	return func(yield func(target.Target, error) bool) {
		emit := func(text string) bool {
			for input, err := range target.Expand(ctx, text, opts.targets) {
				if !yield(input, err) {
					return false
				}
			}
			return true
		}
		for _, text := range targets {
			if !emit(text) {
				return
			}
		}
		if opts.input == "" {
			return
		}
		reader := stdin
		if opts.input != "-" && opts.input != "/dev/stdin" {
			file, err := os.Open(opts.input) // #nosec G304 -- explicit input list path.
			if err != nil {
				yield(target.Target{}, err)
				return
			}
			defer func() { _ = file.Close() }()
			reader = file
		}
		for text, err := range target.Lines(reader) {
			if err != nil {
				yield(target.Target{}, err)
				return
			}
			if !emit(text) {
				return
			}
		}
	}
}
func openReport(path, format string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600) // #nosec G304 -- explicit local report path.
	if err != nil {
		return nil, err
	}
	if format == "json" || format == "xml" || format == "magictree" {
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return nil, err
		}
		if info.Size() != 0 {
			_ = file.Close()
			return nil, fmt.Errorf("%s report already contains data; choose a new file or use JSON verbose for appendable records", format)
		}
	}
	return file, nil
}
func isTerminal(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}
func safe(text string) string {
	return strings.Map(func(c rune) rune {
		if c < 32 || c == 127 || c >= 0x80 && c <= 0x9f {
			return ' '
		}
		return c
	}, text)
}
