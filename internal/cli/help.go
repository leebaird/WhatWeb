package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/leebaird/WhatWeb/internal/catalog"
)

const helpText = `Usage: whatweb [options] <targets>

Identify web technologies from URLs, hostnames, IP ranges, or saved responses.

Targets:
  -i, --input-file FILE        Read targets from a file; use - for standard input
      --url-prefix TEXT       Prepend text to each target
      --url-suffix TEXT       Append text to each target
      --url-pattern PATTERN   Substitute each target for %insert%

Scanning:
  -a, --aggression LEVEL      1: passive; 3: probe matches; 4: probe all (default 1)
  -t, --max-threads NUMBER    Concurrent workers (default 25)
      --follow-redirect MODE always, never, http-only, meta-only, same-site
      --max-redirects NUMBER  Redirect limit (default 10)
      --open-timeout SECONDS Connection timeout (default 15)
      --read-timeout SECONDS Response timeout (default 30)
      --wait SECONDS         Delay after each request
      --max-body-bytes SIZE  Response and input-file limit (default 16777216)

HTTP and authentication:
  -U, --user-agent AGENT      Override the User-Agent header
  -H, --header NAME:VALUE     Set a header; an empty value suppresses it
  -u, --user USER:PASSWORD    HTTP basic authentication
  -c, --cookie COOKIES        Explicit cookies for the selected targets
      --cookie-jar FILE      Load and save cookies with domain/path restrictions
      --no-cookies           Disable automatic cookie handling
      --proxy HOST[:PORT]    HTTP or HTTPS proxy (default port 8080)
      --proxy-user USER:PASS Proxy authentication
      --insecure            Explicitly disable scan-target TLS verification
      --client-cert FILE    PEM client certificate and optional chain
      --client-key FILE     PEM private key (PKCS#8 must be unencrypted)
      --client-key-pass PASS Passphrase for a legacy PEM-encrypted key

Detectors:
  -l, --list-plugins          List bundled plugins
  -I, --info-plugins[=WORDS]  Show plugin details, optionally filtered
      --search-plugins TEXT Search plugin names and descriptions
  -p, --plugins LIST         Names, JSON files, or bundled groups; +/- adds/removes
      --custom-plugin JSON  Define Custom-Plugin from a JSON match object
  -g, --grep TEXT|/REGEXP/    Report only targets matching this expression
      --dorks PLUGIN        Show a plugin's search queries
      --country-database CSV Use an explicit DB-IP country CSV (IPv4 and IPv6)

Output:
  -v, --verbose              Detailed reports; repeat for match details
  -q, --quiet                Suppress the default standard-output report
      --color MODE          auto, always, or never
      --no-errors           Suppress diagnostic messages
      --log-errors FILE     Append diagnostics to a file
      --log-brief FILE      Append one-line reports
      --log-verbose FILE    Append detailed reports
      --log-object FILE     Append structured match inspection
      --log-json FILE       Write a JSON array to a new or empty file
      --log-json-verbose FILE Append one detailed JSON record per line
      --log-xml FILE        Write XML to a new or empty file
      --log-magictree FILE  Write MagicTree XML to a new or empty file
      --log-sql FILE        Append MySQL insert statements
      --log-sql-create FILE Write MySQL table definitions
      --output-sync         Flush each result immediately
      --output-buffer-size N Buffer up to N results (default 1)

Optional backends:
      --log-mongo-database NAME   Enable MongoDB logging
      --log-mongo-host HOST       MongoDB host or URI
      --log-mongo-collection NAME Collection (default whatweb)
      --log-mongo-username USER   MongoDB authentication user
      --log-mongo-password PASS   MongoDB authentication password
      --log-elastic-host HOST     Enable Elasticsearch logging
      --log-elastic-index NAME    Index (default whatweb)

Help:
  -h, --help                  Show this help
      --short-help            Show usage
      --version               Display the version
      --debug                 Stop on the first scan diagnostic

Use - as a log filename to write to standard output. Custom plugins use JSON;
no executable plugin source is loaded. TLS certificates are verified by default.
`

func showPlugins(w io.Writer, definitions []catalog.Plugin, opts options) error {
	// Names have registry semantics: a later definition replaces an earlier one.
	registry := make(map[string]catalog.Plugin)
	for _, p := range definitions {
		registry[p.Name] = p
	}
	ordered := make([]catalog.Plugin, 0, len(registry))
	for _, p := range registry {
		ordered = append(ordered, p)
	}
	slices.SortFunc(ordered, func(a, b catalog.Plugin) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	count := 0
	for _, p := range ordered {
		if opts.dorks != "" {
			if strings.EqualFold(p.Name, opts.dorks) {
				for _, query := range p.Dorks {
					if _, err := fmt.Fprintln(w, safe(fmt.Sprint(query))); err != nil {
						return err
					}
				}
				return nil
			}
			continue
		}
		if opts.showInfo && opts.info != "" {
			match := true
			for term := range strings.SplitSeq(strings.ToLower(opts.info), ",") {
				if !strings.Contains(strings.ToLower(p.Name+" "+p.Description), strings.TrimSpace(term)) {
					match = false
					break
				}
			}
			if !match {
				continue
			}
		}
		count++
		if opts.showInfo {
			if _, err := fmt.Fprintf(w, "%s\n  Version: %s\n  Authors: %s\n  %s\n  Website: %s\n\n", safe(p.Name), safe(p.Version), safe(strings.Join(p.Authors, ", ")), safe(p.Description), safe(p.Website)); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "%-32s %s\n", safe(p.Name), safe(p.Description)); err != nil {
				return err
			}
		}
	}
	if opts.dorks != "" {
		return fmt.Errorf("plugin not found: %s", opts.dorks)
	}
	_, err := fmt.Fprintf(w, "Total: %d Plugins\n", count)
	return err
}
