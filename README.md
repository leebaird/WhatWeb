# WhatWeb

WhatWeb identifies web servers, frameworks, content management systems, embedded
devices, and other web technologies. This Go 1.27 port embeds the complete bundled
detector catalogue and runs without a Ruby interpreter or external plugin files.

Developed by [Andrew Horton](https://github.com/urbanadventurer/) and
[Brendan Coles](https://github.com/bcoles/).
Updates and improvements by [Lee Baird / Discover](https://github.com/leebaird/).
Original contributors and detector authors are credited in [the credits](docs/CREDITS.md)
and the embedded catalogue. Licensed under GPL-2.0-or-later; see [LICENSE](LICENSE).

## Install and run

Install a release package or build a snapshot package following the
[installation guide](INSTALL.md), then run:

```sh
whatweb https://example.com
whatweb -i targets.txt --log-json results.json
whatweb -a 3 -v https://example.com
whatweb --help
```

Targets may be URLs, hostnames, IPv4 ranges, CIDRs, IPv6 addresses, or saved HTML
and HTTP responses. Bare hostnames try HTTP and HTTPS. Query strings, ports, and
case-sensitive paths identify distinct targets. Use only targets you are authorized
to scan.

TLS certificates are verified by default. Use `--insecure` explicitly for scan
targets with certificates you cannot verify. Response sizes, redirects, workers,
and detector operations have bounds. Credentials are stripped on redirects and
active probes that change origin.

## Detection and reports

The embedded catalogue contains 1,834 main definitions, 30 disabled definitions,
and seven tutorial definitions. The default selection includes the main and
tutorial groups; a historical duplicate name is resolved by the last definition.
`--list-plugins`, `--info-plugins`, and `--search-plugins` show the available rules.

| Aggression | Behaviour |
| --- | --- |
| `1` (default) | Inspect each fetched response without detector probes |
| `3` | Run additional probes for detectors that already matched |
| `4` | Run every selected detector's probes |

Redirects are scanned separately, including at level 1. Reports support brief and
verbose text, object inspection, JSON, detailed JSON lines, XML, MagicTree XML,
and MySQL statements. MongoDB and Elasticsearch logging are optional.

Custom detectors use [JSON definitions](docs/plugins.md); executable custom source
is not loaded. The [compatibility notes](docs/go-port.md) describe deliberate bug
fixes, security changes, and the comparison tests.

## Install and develop

[Installation](INSTALL.md) covers portable archives, DEB, RPM, Arch packages,
unsigned macOS installers, and building packages from source. Both amd64 and arm64
are configured for Linux and macOS. Packages include `whatweb` and `whatweb-tools`.

```sh
make check       # formatting, lint, tests, vet, release configuration
make race        # race detector and shuffled tests
make snapshot    # local GoReleaser packages; never publishes
```

Development tools require golangci-lint 2.13.2 and GoReleaser 2.18.2. See
[development and releases](docs/development.md) and [research helpers](docs/tools.md).
GitHub Actions use immutable action commit hashes and separate build permissions
from draft-release uploads.
