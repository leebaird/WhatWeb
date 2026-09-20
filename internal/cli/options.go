package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/output"
	"github.com/leebaird/WhatWeb/internal/scanner"
	"github.com/leebaird/WhatWeb/internal/target"
)

type logOption struct{ format, path string }
type options struct {
	http                                                                   httpx.Config
	scan                                                                   scanner.Config
	targets                                                                target.Options
	input, plugins, custom, grep, agent, user, cookie, proxy, proxyUser    string
	countryDatabase                                                        string
	clientCert, clientKey, clientPass                                      string
	headers                                                                []string
	logs                                                                   []logOption
	errorFile, color, info, dorks                                          string
	verbosity, buffer                                                      int
	quiet, noErrors, debug, sync, help, shortHelp, version, list, showInfo bool
	mongo                                                                  output.MongoConfig
	elasticHost, elasticIndex                                              string
	elastic                                                                bool
}
type counter struct{ value *int }

func (c counter) String() string { return strconv.Itoa(*c.value) }
func (c counter) Set(text string) error {
	enabled, err := strconv.ParseBool(text)
	if err != nil {
		return err
	}
	if enabled {
		*c.value++
	}
	return nil
}
func (counter) IsBoolFlag() bool { return true }

func parse(args []string, version string) (options, []string, error) {
	opts := options{http: httpx.DefaultConfig(), scan: scanner.DefaultConfig(), agent: "WhatWeb/" + version, color: "auto", buffer: 1}
	flags := flag.NewFlagSet("whatweb", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	str := func(dest *string, names, def string) {
		for name := range strings.SplitSeq(names, ",") {
			flags.StringVar(dest, name, def, "")
		}
	}
	integer := func(dest *int, names string, def int) {
		for name := range strings.SplitSeq(names, ",") {
			flags.IntVar(dest, name, def, "")
		}
	}
	boolean := func(dest *bool, names string) {
		for name := range strings.SplitSeq(names, ",") {
			flags.BoolVar(dest, name, false, "")
		}
	}
	duration := func(dest *time.Duration, name string) {
		flags.Func(name, "", func(text string) error {
			n, err := strconv.ParseFloat(text, 64)
			if err != nil || n < 0 || n > 3600 {
				return fmt.Errorf("%s must be between 0 and 3600 seconds", name)
			}
			*dest = time.Duration(n * float64(time.Second))
			return nil
		})
	}
	str(&opts.input, "input-file,i", "")
	str(&opts.countryDatabase, "country-database", "")
	str(&opts.plugins, "plugins,p", "")
	str(&opts.custom, "custom-plugin", "")
	str(&opts.grep, "grep,g", "")
	str(&opts.targets.Prefix, "url-prefix", "")
	str(&opts.targets.Suffix, "url-suffix", "")
	str(&opts.targets.Pattern, "url-pattern", "")
	str(&opts.agent, "user-agent,U", opts.agent)
	str(&opts.user, "user,u", "")
	str(&opts.cookie, "cookie,c", "")
	str(&opts.proxy, "proxy", "")
	str(&opts.proxyUser, "proxy-user", "")
	str(&opts.clientCert, "client-cert", "")
	str(&opts.clientKey, "client-key", "")
	str(&opts.clientPass, "client-key-pass", "")
	str(&opts.http.CookieFile, "cookie-jar", "")
	boolean(&opts.http.NoCookies, "no-cookies")
	boolean(&opts.http.Insecure, "insecure")
	integer(&opts.scan.Workers, "max-threads,t", 25)
	integer(&opts.scan.Aggression, "aggression,a", 1)
	integer(&opts.scan.MaxRedirects, "max-redirects", 10)
	str(&opts.scan.FollowRedirect, "follow-redirect", "always")
	duration(&opts.http.OpenTimeout, "open-timeout")
	duration(&opts.http.ReadTimeout, "read-timeout")
	duration(&opts.scan.Wait, "wait")
	flags.Int64Var(&opts.http.MaxBodyBytes, "max-body-bytes", httpx.DefaultMaxBodyBytes, "")
	for _, name := range []string{"header", "H"} {
		flags.Func(name, "", func(value string) error { opts.headers = append(opts.headers, value); return nil })
	}
	for _, format := range []string{"brief", "verbose", "object", "xml", "json", "json-verbose", "magictree", "sql", "sql-create"} {
		flags.Func("log-"+format, "", func(path string) error {
			if path == "" {
				return errors.New("log path cannot be empty")
			}
			opts.logs = append(opts.logs, logOption{format: format, path: path})
			return nil
		})
	}
	str(&opts.errorFile, "log-errors", "")
	str(&opts.color, "color,colour", "auto")
	boolean(&opts.quiet, "quiet,q")
	boolean(&opts.noErrors, "no-errors")
	boolean(&opts.debug, "debug")
	boolean(&opts.sync, "output-sync")
	integer(&opts.buffer, "output-buffer-size", 1)
	boolean(&opts.help, "help,h")
	boolean(&opts.shortHelp, "short-help")
	boolean(&opts.version, "version")
	boolean(&opts.list, "list-plugins,l")
	for _, name := range []string{"verbose", "v"} {
		flags.Var(counter{value: &opts.verbosity}, name, "")
	}
	for _, name := range []string{"info-plugins", "search-plugins", "I"} {
		flags.Func(name, "", func(text string) error { opts.info = text; opts.showInfo = true; return nil })
	}
	str(&opts.dorks, "dorks", "")
	str(&opts.mongo.Host, "log-mongo-host", "")
	str(&opts.mongo.Database, "log-mongo-database", "")
	str(&opts.mongo.Collection, "log-mongo-collection", "whatweb")
	str(&opts.mongo.Username, "log-mongo-username", "")
	str(&opts.mongo.Password, "log-mongo-password", "")
	flags.Func("log-elastic-host", "", func(text string) error { opts.elasticHost = text; opts.elastic = true; return nil })
	flags.Func("log-elastic-index", "", func(text string) error { opts.elasticIndex = text; opts.elastic = true; return nil })
	reordered, err := interspersed(flags, args)
	if err != nil {
		return opts, nil, err
	}
	if err := flags.Parse(reordered); err != nil {
		return opts, nil, err
	}
	opts.scan.MaxFileBytes = opts.http.MaxBodyBytes
	if opts.color != "auto" && opts.color != "always" && opts.color != "never" {
		return opts, nil, errors.New("color must be auto, always, or never")
	}
	return opts, flags.Args(), nil
}

func interspersed(flags *flag.FlagSet, args []string) ([]string, error) {
	var options, targets []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			targets = append(targets, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			targets = append(targets, arg)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !strings.HasPrefix(arg, "--") && len(name) > 1 && flags.Lookup(name) == nil {
			short := name[:1]
			if short == "v" && strings.Trim(name, "v") == "" {
				for range len(name) {
					options = append(options, "-v")
				}
				continue
			}
			if flags.Lookup(short) != nil {
				name = short
				value = arg[2:]
				hasValue = true
			}
		}
		definition := flags.Lookup(name)
		if definition == nil {
			return nil, fmt.Errorf("unknown option --%s", name)
		}
		if hasValue {
			options = append(options, "--"+name+"="+value)
			continue
		}
		if boolean, ok := definition.Value.(interface{ IsBoolFlag() bool }); ok && boolean.IsBoolFlag() {
			options = append(options, "--"+name)
			continue
		}
		if name == "info-plugins" || name == "I" {
			options = append(options, "--"+name+"=")
			continue
		}
		if i+1 >= len(args) {
			return nil, fmt.Errorf("--%s requires a value", name)
		}
		i++
		options = append(options, "--"+name+"="+args[i])
	}
	options = append(options, "--")
	return append(options, targets...), nil
}
