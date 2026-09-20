# MongoDB PKCS#8 adapter

The official MongoDB driver imports `github.com/youmark/pkcs8`. The root module
replaces that dependency with this local module; no upstream PKCS#8 implementation
is downloaded or compiled. This adapter exposes only the parser used by the driver
and delegates unencrypted key parsing to `crypto/x509`.

Password-encrypted PKCS#8 is deliberately unsupported. Convert these keys before
use, and protect unencrypted key files with owner-only permissions. Legacy
PEM-encrypted keys remain supported through the standard library where applicable.

The integration tests in `../pkcs8test` run as part of the root test suite and
verify both the adapter and MongoDB's certificate configuration path. Remove this
adapter when the official driver no longer requires the upstream import.
