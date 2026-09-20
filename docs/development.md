# Development and releases

Use Go 1.27.1, golangci-lint 2.13.2, and GoReleaser 2.18.2. `go.mod` sets the Go
1.27 language version. Only approved runtime dependencies are required; versions
and module checksums are committed.

`make check` checks formatting, lint, unit/integration tests, vet, and the
GoReleaser configuration. `make race` runs all tests with the race detector and
randomized order.
`make fmt` applies formatting explicitly. `make snapshot` creates four portable
archives and six Linux packages without publication. `VERSION` defaults to
`0.6.4-dev` and may be overridden for snapshots. GoReleaser recreates `dist/` on
each snapshot build. Install the resulting package or extract a portable archive
as described in [the installation guide](../INSTALL.md).

The local PKCS#8 compatibility module is included in lint and vet checks. Its
integration tests live in the root module so ordinary tests and race checks also
exercise MongoDB's key-loading path. Password-encrypted PKCS#8 is deliberately
unsupported; see [dependency notes](go-port.md#dependencies).

Fuzz targets live in `internal/target` and `internal/migration`:

```sh
go test ./internal/target -run '^$' -fuzz FuzzParseURL -fuzztime 30s
go test ./internal/migration -run '^$' -fuzz FuzzLiteralParser -fuzztime 30s
go test ./internal/migration -run '^$' -fuzz FuzzCompileHook -fuzztime 30s
```

The default tests require loopback sockets but make no public scan requests.
Optional migration comparison uses a separately supplied original checkout:

```sh
WHATWEB_REFERENCE=/path/to/reference/whatweb go test ./internal/migration -run TestReferenceDetectors -timeout 10m
```

That optional reference command needs the original interpreter externally. The
repository, normal test suite, build, and scanner have no Ruby implementation or
runtime requirement. `go run ./cmd/plugin-inventory -source /path/to/reference`
reconstructs the catalogue using the Go source importer; it never evaluates the
reference plugin source. Ordinary releases do not run the importer.

## Release workflow

A pushed semantic-version tag (`vMAJOR.MINOR.PATCH`, optionally prerelease) starts
`.github/workflows/release.yml`. The reusable CI workflow runs Linux/macOS race
tests, vet, lint, and packaging. The pinned GoReleaser action runs `release` to
produce the four archives and six Linux packages; pull requests and branch builds
use `--snapshot`, and tags use their release version. Both modes disable publication.

The macOS matrix uses `goreleaser build --single-target` for each architecture and
passes those binaries to the Go installer helper. This uses free GoReleaser;
[its built-in `.pkg` feature requires Pro](https://goreleaser.com/customization/package/pkg/).
The helper invokes Apple's `pkgbuild` and `productbuild` to create unsigned
installers, which CI expands with `pkgutil` to check their structure.

Every external action uses a full commit SHA with a version comment. References
within this repository use GitHub's `$/` syntax to resolve at the running commit;
the workflow-reference tests enforce both rules. Run `zizmor --offline .github`
to check the workflows locally.
Checkout does not persist credentials. Dependency caching is disabled, and jobs
have timeouts and read-only tokens during compilation and testing.

Only the final job has `contents: write`. It checks out no repository and installs
no packages. A Go uploader built in the read-only job consumes artifacts from the
same workflow run, validates the exact inventory and GoReleaser digests, verifies
the tag still resolves to the triggering commit, and creates a **draft** release.
The final checksum manifest includes both macOS installers. Publishing the draft
remains a separate maintainer action. Failed uploads leave a draft for inspection;
the uploader does not overwrite or delete releases.

Configure branch protection, tag rules, and any required release-environment
reviewers through repository settings. Workflow files cannot enforce those external
settings. Dependabot groups module and action updates separately; review updates
before merging. Native `.pkg` execution is validated by the macOS job and cannot
be tested using Apple's tools on Linux.
