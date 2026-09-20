# Go port and compatibility

The scanner, detector runtime, developer helpers, tests, and release tools are
implemented in Go. The scanner does not load or execute Ruby. The language target
is Go 1.27; CI selects Go 1.27.1 and disables automatic toolchain downloads.

## Bundled catalogue

The baseline is commit `576e16f7` of this repository. The embedded catalogue
records the original source path, SHA-256, authors, metadata, signatures, and
converted hook programs for every one of 1,871 source definitions: 1,834 main,
30 disabled, and seven tutorials. There are no pending rule or hook conversions.
The historical `nopCommerce` name collision retains last-definition-wins behaviour.

Literal signatures run through Go's regular-expression engine. The bounded Go
program evaluator implements the operations required by bundled hooks. It has
explicit context, operation, nesting, capture, and request limits; it has no
filesystem access, process execution, or dynamic code loading. Embedded hooks can
request HTTP(S) probes only through the scanner's transport. External custom
plugins use the narrower JSON rule interface described in [plugins.md](plugins.md).

The port preserves target expansion, detector selection, aggression 1/3/4, capture
offsets, certainty, historical MD5 fingerprints and version tables, GHDB matching,
cookies, proxies, client certificates, redirect modes, output filters, and all
existing report/backend choices. Text inspection retains familiar field names;
formatting and HTTP headers are normalized. Custom source expressions deliberately
migrate to JSON and arbitrary Ruby callbacks are not supported.

## Approved behaviour corrections

- TLS certificates are verified by default, with an explicit `--insecure` option.
  TLS 1.2 is the minimum. This option does not weaken backend or data-update TLS.
- Queries, ports, and case-sensitive paths remain distinct targets.
- Mixed numeric and string detected versions are all retained in valid JSON.
  The original could drop the complete result during logging.
- phpFox decodes Base64 version metadata without relying on an unloaded module.
- Spiceworks extracts its matched version without consulting an undefined variable.
- Aruba configuration, EverFocus, Microsoft Office XML, pcextreme, Polycom,
  PROLiNK, and SpinetiX hooks apply prefixes to individual captures instead of
  crashing while concatenating strings and arrays. Polycom extracts the actual
  username when constructing account results.
- Sophos reads Server and Location fields directly, preserving hostname detection
  without depending on response-header order or casing. Verbose headers use the
  standard HTTP client's normalized fields and LF line endings.
- Data update helpers use the approved Tranco and DB-IP services instead of the
  former hard-coded services. Their data and licensing are documented separately.

Security-related output changes escape terminal control characters, XML text,
and SQL values; credentials are redacted from request metadata. JSON/XML document
logs require a new or empty file to prevent invalid document concatenation.
Cookies obey domain/path/Secure restrictions and a public suffix list. Redirects
and probes that cross origins drop caller-supplied secrets. Proxy scans retain
the target hostname instead of reporting the proxy address as the target IP.

## Verification and its limits

A loopback comparison against the original scanner matched 1,801 reference JSON
records outside the explicitly repaired detector cases. The original omitted one
mixed-version result; its repaired expectation is included, giving 1,802 saved
Go regression fixtures. The ordinary suite runs those fixtures without a reference
checkout. Separate tests cover repaired detectors, all bundled detectors at
aggression 1/3/4, positive active WordPress probing, probe ordering, tied version
fingerprints, redirects, credentials, proxies, mutual TLS, cookies, file inputs,
output escaping, backend requests, and resource limits. Fuzz targets exercise
normalization and the migration parsers.

These generated fixtures and focused tests provide repeatable compatibility
evidence; they are not an exhaustive proof over every possible website response.
Live MongoDB deployments and downstream report consumers should also exercise
their own integration environments. Native PKG building is checked on macOS CI;
Apple's packaging tools cannot run on a Linux development host. No external site
scans are needed for the default test suite.

## Dependencies

The standard library implements HTTP/TLS, JSON/XML/CSV, regex matching, hashing,
concurrency, filesystem operations, and packaging orchestration. Approved runtime
exceptions are pinned in `go.mod` and `go.sum`:

- `golang.org/x/net`, with required `x/text`, supplies IDNA and the public suffix
  list used by the standard cookie jar.
- `go.mongodb.org/mongo-driver/v2` and its required dependencies implement MongoDB
  authentication and the wire protocol.
- The MongoDB driver's `github.com/youmark/pkcs8` import is redirected to a small
  [local `crypto/x509` adapter](../internal/compat/pkcs8/README.md). The upstream
  implementation is not downloaded or compiled. Password-encrypted PKCS#8 keys
  are rejected explicitly for both scanning and MongoDB; supply unencrypted
  PKCS#8 keys with owner-only file permissions. Legacy PEM encryption remains
  supported through the standard library.

The build-only GoReleaser and golangci-lint tools are not linked into
the scanner. [Development](development.md) describes reference regeneration,
fuzzing, pinned CI, and the draft-release process.
