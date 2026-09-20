# Research helpers

`whatweb-tools` replaces the former scripts with Go commands. Use `--help` for
syntax. All network traffic is explicit; starting the scanner never updates data.

| Former helper | Go command |
| --- | --- |
| `get-pattern` | `whatweb-tools pattern URL_OR_FILE` |
| `find-common-stuff` | `whatweb-tools common -threshold 0.25 FILE...` |
| `wget-list` | `whatweb-tools download -output EXISTING_DIRECTORY URL_LIST` |
| `update-alexa` | `whatweb-tools update-domains -output NEW_DIRECTORY` |
| `update-ip-to-country-database` | `whatweb-tools update-country -output NEW_DIRECTORY` |
| `verify-nikto` | `whatweb-tools verify-nikto NIKTO_LOG` |
| `country-scanner` | `whatweb-tools country-scan -database COUNTRY_CSV -country CC` |
| Old plugin-format migration | `go run ./cmd/plugin-inventory -source ORIGINAL_CHECKOUT` |

Pattern and common-item results are JSON. Saved responses use SHA-256-derived
filenames instead of putting untrusted URLs into filenames. Existing files are
never overwritten. TLS is verified; `pattern` and `download` have an explicit
`-insecure` switch for scan targets.

Nikto verification reads the hostname, port, TLS indicator, and finding paths
from the log. It rejects findings that change origin and scans with the disabled
plugin group included. It returns JSON with detector counts, unique tag hashes,
and the full results. It does not require an external WhatWeb executable.

Country sampling accepts an explicit database and samples IPv4 addresses uniformly
within the selected country's ranges. `-count` is the desired number of successful
results; `-attempts` bounds the number of sampled addresses. Reaching that bound
before the requested count returns an error. It uses the Go HTTP scanner and
requires neither nmap nor geoipgen. `country-list` lists database country codes.
Only run sampling against address ranges you are authorized to scan.

## Automatic data downloads

The approved replacements are [Tranco](https://tranco-list.eu/) for daily domain
rankings and [DB-IP Country Lite](https://db-ip.com/db/lite.php) for monthly country
ranges. These use verified HTTPS, bounded downloads/decompression, strict CSV
validation, private staging, and a new output directory. Files are not extracted
using archive-supplied paths. Interrupted or invalid updates leave existing data
untouched.

```sh
whatweb-tools update-domains -output ./tranco-current
whatweb-tools update-country -output ./country-current
whatweb --country-database ./country-current/country.csv https://example.com
```

Domain updates produce `top-10.txt`, `top-100.txt`, `top-1000.txt`, and
`top-1000000.txt`. Country updates produce `country.csv`. Both include `source.json`
with the final download URL, timestamp, Last-Modified value, downloaded archive's
SHA-256, and attribution. The digest records what was downloaded; it is not a
provider signature. Country lookup supports IPv4 and IPv6 with the selected CSV.
Ranking placeholders such as `_wildcard_.ph` are retained in their original rank;
the scanner reports names that fail hostname validation rather than scanning them.
Without `--country-database`, the embedded historical IPv4 database is retained
for compatibility. Its age limits geolocation accuracy.

DB-IP data requires attribution under CC BY 4.0. Tranco combines providers with
separate terms, including CC BY-SA 4.0 and CC BY-NC 4.0 inputs; consult its current
provider terms before redistributing or commercially using downloaded rankings.
New provider data is not automatically bundled into releases. Keep `source.json`
with any datasets you retain or redistribute.
