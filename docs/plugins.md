# Custom plugins

External plugins are declarative JSON. They cannot execute code, open files, run
commands, or install dependencies. The richer bundled detector programs are
embedded, reviewed data interpreted by Go; external programs are rejected.

Start with [examples/custom-plugin.json](../examples/custom-plugin.json):

```sh
whatweb -p ./examples/custom-plugin.json https://example.com
whatweb -p +./examples/custom-plugin.json https://example.com
whatweb --custom-plugin '{"text":"Powered by Example Product"}' https://example.com
```

A plain file selects that plugin. A `+` selection adds to the defaults; `-` removes
from the selected group. Comma-separated names and JSON directories are accepted.
The virtual groups `plugins`, `my-plugins`, and `plugins-disabled` select embedded
definitions. `-p +` adds the disabled group. Historical bundled filenames remain
selection aliases, even though no source files are loaded from those paths.

Each file has a `name`, optional metadata (`authors`, `version`, `description`,
`website`, `dorks`), and a nonempty `matches` array. Supported rule fields:

| Field | Meaning |
| --- | --- |
| `text` | Literal text to find |
| `regexp` | Pattern declaration, e.g. `{"regexp":"Product/([0-9.]+)","options":0}` |
| `version`, `os`, `string`, `account`, `model`, `firmware`, `module`, `filepath` | Static reported value, or a pattern declaration to extract captures |
| `search` | `body` (default), `headers`, `all`, `headers[server]`, `uri.path`, `uri.query`, or `uri.extension` |
| `offset` | Zero-based capture selection; negative offsets count from the end |
| `certainty` | Reported confidence, normally 100 |
| `url` | Probe path and URL match guard |
| `status` | HTTP status guard |
| `md5` | Historical body fingerprint; never used for authentication |
| `tagpattern` | Comma-separated HTML tag sequence |
| `ghdb` | Legacy search-query rule |
| `name` | Human-readable match label |

A URL/status guard alone does not create a match. A rule with multiple match
criteria retains the bundled engine's OR semantics, followed by guards.
Aggression 3 requires a passive match before probing; aggression 4 probes all
selected rules. Cross-origin probes do not inherit target credentials.

Patterns use Go's linear-time regular-expression engine, with compatibility for
bundled patterns: `^`/`$` are line anchors, option 1 is case-insensitive, option 2
ignores unescaped whitespace/comments, and option 4 makes dots include newlines.
General backreferences and lookaround are unsupported. A few specific bundled
legacy expressions have narrow, tested translations. Invalid patterns fail during
loading. Custom files are limited to 4 MiB and 10,000 rules.

`whatweb-tools pattern FILE_OR_URL` generates candidate title, tag-pattern, and MD5
rules. Review these before adding them to a detector. Bundled changes belong in
`internal/catalog/data/plugins.json` or the Go native detector implementation,
with representative positive and negative tests.
