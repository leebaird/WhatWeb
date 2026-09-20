// Package devtools provides Go replacements for detector research helpers.
package devtools

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/geodata"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/output"
	"github.com/leebaird/WhatWeb/internal/scanner"
	"github.com/leebaird/WhatWeb/internal/target"
)

const help = `Usage: whatweb-tools COMMAND [options]
  pattern TARGET                    Generate JSON match rules from a URL or file
  common [-threshold 0.25] FILE...   Find recurring HTML tags and quoted values
  download [-output DIR] LIST        Save bounded HTTP responses for research
  update-domains [-output DIR]       Download the current Tranco domain ranking
  update-country [-output DIR]       Download this month's DB-IP Country Lite CSV
  verify-nikto FILE                  Scan Nikto findings and summarize detectors
  country-scan -database CSV -country CC [-count 1000] [-attempts 10000]
                                    Scan a bounded random IPv4 country sample
  country-list -database CSV         List available country codes

Network commands verify TLS. Use pattern/download -insecure only for targets
whose certificates cannot be verified. Updates always require verified HTTPS.
Data updates create a new directory and include provenance and attribution.
`

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintf(stderr, "whatweb-tools: %s\n", safe(err.Error())); return 1 }
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(stdout, help)
		if err != nil {
			return fail(err)
		}
		return 0
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var destination, database, country string
	var insecure bool
	var threshold float64
	var count, attempts int
	switch args[0] {
	case "pattern", "download":
		flags.BoolVar(&insecure, "insecure", false, "disable target certificate verification")
		if args[0] == "download" {
			flags.StringVar(&destination, "output", ".", "existing output directory")
		}
	case "common":
		flags.Float64Var(&threshold, "threshold", 0.25, "minimum fraction of files")
	case "update-domains", "update-country":
		flags.StringVar(&destination, "output", strings.TrimPrefix(args[0], "update-")+"-data", "new output directory")
	case "country-scan", "country-list":
		flags.StringVar(&database, "database", "", "DB-IP country CSV")
		flags.StringVar(&country, "country", "", "country code")
		flags.IntVar(&count, "count", 1000, "successful targets wanted")
		flags.IntVar(&attempts, "attempts", 10000, "maximum sampled addresses")
	case "verify-nikto":
	default:
		return fail(errors.New("unknown command"))
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return fail(err)
	}
	var err error
	switch args[0] {
	case "pattern":
		if flags.NArg() != 1 {
			return fail(errors.New("pattern needs one URL or file"))
		}
		err = pattern(ctx, flags.Arg(0), insecure, stdout)
	case "download":
		if flags.NArg() != 1 {
			return fail(errors.New("download needs a URL list"))
		}
		err = download(ctx, flags.Arg(0), destination, insecure, stdout)
	case "common":
		err = common(flags.Args(), threshold, stdout)
	case "update-domains":
		err = Update(ctx, "domains", destination)
	case "update-country":
		err = Update(ctx, "country", destination)
	case "verify-nikto":
		if flags.NArg() != 1 {
			return fail(errors.New("verify-nikto needs one log file"))
		}
		err = verifyNikto(ctx, flags.Arg(0), stdout, stderr)
	case "country-scan", "country-list":
		var db *geodata.Database
		db, err = geodata.Load(database)
		if err == nil {
			if args[0] == "country-list" {
				codes := make(map[string]bool)
				for _, r := range db.Ranges {
					codes[r.Country] = true
				}
				var names []string
				for name := range codes {
					names = append(names, name)
				}
				slices.Sort(names)
				_, err = fmt.Fprintln(stdout, strings.Join(names, "\n"))
			} else {
				err = countryScan(ctx, db, country, count, attempts, stdout, stderr)
			}
		}
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
func safe(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r <= 159 {
			return -1
		}
		return r
	}, text)
}
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- explicit local developer input.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, httpx.DefaultMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > httpx.DefaultMaxBodyBytes {
		return nil, httpx.ErrBodyLimit
	}
	return b, nil
}
func fetch(ctx context.Context, client *httpx.Client, text string) (*httpx.Response, error) {
	if !strings.Contains(text, "://") {
		text = "http://" + text
	}
	u, err := target.ParseURL(text)
	if err != nil {
		return nil, err
	}
	return client.Fetch(ctx, httpx.Request{URL: u, Header: http.Header{"User-Agent": {"WhatWeb developer tools"}}})
}
func pattern(ctx context.Context, input string, insecure bool, w io.Writer) error {
	var body []byte
	var err error
	if info, e := os.Stat(input); e == nil && info.Mode().IsRegular() {
		body, err = readFile(input)
	} else {
		config := httpx.DefaultConfig()
		config.Insecure = insecure
		client, e := httpx.New(config)
		if e != nil {
			return e
		}
		defer client.Close()
		res, e := fetch(ctx, client, input)
		if e != nil {
			return e
		}
		body = res.Body
	}
	if err != nil {
		return err
	}
	t := fingerprint.NewTarget(nil, 0, nil, body, "")
	var rules []map[string]any
	if title := regexp.MustCompile(`(?i)<title>[^<]+</title>`).FindString(t.Body); title != "" {
		rules = append(rules, map[string]any{"name": "HTML Page Title", "text": title})
	}
	if t.TagPattern != "" {
		rules = append(rules, map[string]any{"name": "HTML Tag Pattern", "tagpattern": t.TagPattern})
	}
	if len(body) > 0 {
		rules = append(rules, map[string]any{"name": "MD5 hash", "md5": t.MD5})
	}
	return json.NewEncoder(w).Encode(rules)
}
func download(ctx context.Context, list, directory string, insecure bool, w io.Writer) error {
	input, err := readFile(list)
	if err != nil {
		return err
	}
	config := httpx.DefaultConfig()
	config.Insecure = insecure
	client, err := httpx.New(config)
	if err != nil {
		return err
	}
	defer client.Close()
	for line, err := range target.Lines(strings.NewReader(string(input))) {
		if err != nil {
			return err
		}
		res, err := fetch(ctx, client, line)
		if err != nil {
			return err
		}
		hash := sha256.Sum256([]byte(res.URL.String()))
		name := hex.EncodeToString(hash[:]) + ".http"
		f, err := os.OpenFile(filepath.Join(directory, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- explicit output directory with digest-only filename.
		if err != nil {
			return err
		}
		_, writeErr := io.WriteString(f, strings.ReplaceAll(res.RawHeaders, "\n", "\r\n"))
		if writeErr == nil {
			_, writeErr = f.Write(res.Body)
		}
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, name); err != nil {
			return err
		}
	}
	return nil
}

var tags = regexp.MustCompile(`<[^>]+>`)
var quoted = regexp.MustCompile(`<[^>]+("[^"]+")>`)

const ignoredTags = `<head> </script> </head> </title> </html> <script> </body> </td> </a> <html> </tr> </table> <tr> <td> </div> </p> </P> </A> <title> </li> </ul> </style> </span> </form> <li> <p> <ul> </h1> <span> </label> </strong> <strong> <div> </h2> <dt> </h3> <h2> <h3> <noscript> </noscript> <body> <em> </b> <b> </thead> <thead> <table> <br> </font> </em> <h1> <small> </small>`

type commonEntry struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

func common(files []string, threshold float64, w io.Writer) error {
	if len(files) == 0 || !(threshold >= 0 && threshold <= 1) {
		return errors.New("common requires files and a threshold between zero and one")
	}
	ignore := make(map[string]bool)
	for v := range strings.FieldsSeq(ignoredTags) {
		ignore[v] = true
	}
	ignore["<br />"] = true
	ignore[`<br\ />`] = true
	totals := []map[string]int{{}, {}}
	for _, file := range files {
		b, err := readFile(file)
		if err != nil {
			return err
		}
		seen := []map[string]bool{{}, {}}
		for _, tag := range tags.FindAllString(string(b), -1) {
			if !ignore[tag] {
				seen[0][tag] = true
			}
		}
		for _, value := range quoted.FindAllStringSubmatch(string(b), -1) {
			seen[1][value[1]] = true
		}
		for kind, values := range seen {
			for value := range values {
				totals[kind][value]++
			}
		}
	}
	result := make(map[string][]commonEntry)
	for kind, values := range totals {
		key := []string{"tags", "quoted_text"}[kind]
		for value, count := range values {
			if float64(count)/float64(len(files)) >= threshold {
				result[key] = append(result[key], commonEntry{value, count})
			}
		}
		slices.SortFunc(result[key], func(a, b commonEntry) int {
			if a.Count != b.Count {
				return b.Count - a.Count
			}
			return strings.Compare(a.Value, b.Value)
		})
	}
	return json.NewEncoder(w).Encode(result)
}
func NiktoTargets(input string) ([]string, error) {
	var host, port string
	scheme := "http"
	started := false
	var paths []string
	s := bufio.NewScanner(strings.NewReader(input))
	s.Buffer(make([]byte, 4096), 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(s.Text(), "+"))
		key, value, found := strings.Cut(line, ":")
		if found {
			switch strings.TrimSpace(key) {
			case "Target Host", "Target Hostname":
				host = strings.TrimSpace(value)
			case "Target Port":
				port = strings.TrimSpace(value)
			case "Start Time":
				started = true
			}
		}
		if strings.Contains(line, "SSL Info") {
			scheme = "https"
		}
		if started && strings.HasPrefix(line, "/") {
			path, _, _ := strings.Cut(line, ": ")
			paths = append(paths, path)
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if host == "" || port == "" {
		return nil, errors.New("nikto log lacks target hostname or port")
	}
	base, err := target.ParseURL(scheme + "://" + host + ":" + port + "/")
	if err != nil {
		return nil, err
	}
	var result []string
	for _, path := range paths {
		ref, err := url.Parse(path)
		if err != nil || ref.IsAbs() || ref.Host != "" {
			return nil, errors.New("invalid Nikto finding path")
		}
		result = append(result, base.ResolveReference(ref).String())
	}
	if len(result) == 0 {
		return nil, errors.New("nikto log contains no finding paths")
	}
	return result, nil
}
func verifyNikto(ctx context.Context, path string, w, diagnostics io.Writer) error {
	b, err := readFile(path)
	if err != nil {
		return err
	}
	urls, err := NiktoTargets(string(b))
	if err != nil {
		return err
	}
	inputs := func(yield func(target.Target, error) bool) {
		for _, text := range urls {
			u, e := target.ParseURL(text)
			if !yield(target.Target{URL: u}, e) {
				return
			}
		}
	}
	counts := make(map[string]int)
	hashes := make(map[string]bool)
	var results []output.Record
	err = scan(ctx, inputs, nil, func(result scanner.Result) error {
		record := output.NewRecord(result.Target, result.Response.Status, result.Matches)
		results = append(results, record)
		for name, fields := range record.Plugins {
			counts[name]++
			if name == "Tag-Hash" {
				for _, field := range []string{"string", "module"} {
					if values, ok := fields[field].([]any); ok {
						for _, v := range values {
							hashes[fmt.Sprint(v)] = true
						}
					}
				}
			}
		}
		return nil
	}, diagnostics)
	if err != nil {
		return err
	}
	var unique []string
	for hash := range hashes {
		unique = append(unique, hash)
	}
	slices.Sort(unique)
	return json.NewEncoder(w).Encode(map[string]any{"plugin_counts": counts, "tag_hashes": unique, "results": results})
}

var errEnough = errors.New("requested sample complete")

func countryScan(ctx context.Context, db *geodata.Database, country string, count, attempts int, w, diagnostics io.Writer) error {
	if count < 1 || count > 100000 || attempts < count || attempts > 1000000 {
		return errors.New("count must be 1..100000 and attempts between count and 1000000")
	}
	sample, err := db.SamplerIPv4(country)
	if err != nil {
		return err
	}
	inputs := func(yield func(target.Target, error) bool) {
		for range attempts {
			if ctx.Err() != nil {
				return
			}
			ip, err := sample()
			if err != nil {
				yield(target.Target{}, err)
				return
			}
			u := &url.URL{Scheme: "http", Host: ip.String(), Path: "/"}
			if !yield(target.Target{URL: u}, nil) {
				return
			}
		}
	}
	completed := 0
	err = scan(ctx, inputs, db, func(result scanner.Result) error {
		if completed >= count {
			return errEnough
		}
		if err := json.NewEncoder(w).Encode(output.NewRecord(result.Target, result.Response.Status, result.Matches)); err != nil {
			return err
		}
		completed++
		if completed == count {
			return errEnough
		}
		return nil
	}, diagnostics)
	if errors.Is(err, errEnough) {
		return nil
	}
	if err != nil {
		return err
	}
	if completed < count {
		return fmt.Errorf("attempt limit reached after %s successful targets", strconv.Itoa(completed))
	}
	return nil
}
func scan(ctx context.Context, inputs iter.Seq2[target.Target, error], db *geodata.Database, report func(scanner.Result) error, diagnostics io.Writer) error {
	data, err := catalog.Bundled()
	if err != nil {
		return err
	}
	defs, err := catalog.Select(data.Plugins, "+")
	if err != nil {
		return err
	}
	engine, err := detector.New(defs)
	if err != nil {
		return err
	}
	engine.SetCountryDatabase(db)
	client, err := httpx.New(httpx.DefaultConfig())
	if err != nil {
		return err
	}
	defer client.Close()
	config := scanner.DefaultConfig()
	config.FollowRedirect = "never"
	runner, err := scanner.New(config, client, engine)
	if err != nil {
		return err
	}
	return runner.Scan(ctx, inputs, report, func(location, plugin string, err error) {
		_, _ = fmt.Fprintf(diagnostics, "%s %s: %s\n", safe(location), safe(plugin), safe(err.Error()))
	})
}
