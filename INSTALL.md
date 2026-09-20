# Installation

WhatWeb runs as a standalone Go binary. Ruby, Bundler, and plugin installation
steps are not required. Linux and macOS builds target amd64 and arm64.

## Release artifacts

The release workflow produces:

- `whatweb_VERSION_linux_ARCH.tar.gz` and `whatweb_VERSION_darwin_ARCH.tar.gz`.
- Linux `.deb`, `.rpm`, and `.pkg.tar.zst` packages.
- `whatweb_VERSION_darwin_ARCH.pkg` native macOS installers.
- `checksums.txt` covering every artifact.

Replace VERSION and ARCH with the actual release values. Check the SHA-256 digest
against `checksums.txt` before installation. The macOS installers are initially
unsigned and unnotarized; macOS may require explicit approval in system settings.

Linux packages install both commands under `/usr/bin`. Use your normal package
manager (`apt install ./FILE.deb`, `dnf install ./FILE.rpm`, or `pacman -U FILE.pkg.tar.zst`).
Native macOS installers place commands under `/usr/local/bin`, with documentation
and the manual under `/usr/local/share`. Install only the package for your CPU.

For portable use, extract the matching archive into a dedicated directory and run
`./whatweb`. Keep `whatweb.xsl` beside XML reports when using the stylesheet.

## Configuration

Custom plugins are explicit JSON inputs; see [the plugin guide](docs/plugins.md).
Existing Ruby custom plugins must be rewritten. Cookie jars are written privately
in the new domain-aware JSON format; legacy jars are accepted on input.

Client certificates and keys use PEM files. PKCS#8 keys must be unencrypted;
`ENCRYPTED PRIVATE KEY` blocks are rejected for both scanning and MongoDB logging.
Convert password-encrypted PKCS#8 keys before use and restrict the resulting key
file to its owner. The `--client-key-pass` option still supports legacy PEM encryption.

## Building packages from source

Install Go 1.27.1 and GoReleaser 2.18.2. From the repository root:

```sh
go mod download
go mod verify
make snapshot
```

GoReleaser recreates `dist/` with Linux packages and portable Linux/macOS archives
without publishing them. Install the matching package with your package manager,
or extract the matching archive as described above. The snapshot version defaults
to `0.6.4-dev`; override it with `make snapshot VERSION=1.2.3-dev`.

Native installers use free GoReleaser plus the Go packaging helper and require
Apple's `pkgbuild` and `productbuild` on macOS. For an arm64 snapshot:

```sh
GORELEASER_CURRENT_TAG=v0.6.4-dev GOOS=darwin GOARCH=arm64 \
  goreleaser build --snapshot --single-target --clean
go run ./cmd/package-macos \
  -binary dist/whatweb_darwin_arm64_v8.0/whatweb \
  -tools dist/whatweb-tools_darwin_arm64_v8.0/whatweb-tools \
  -version 0.6.4-dev -arch arm64 -output dist/whatweb_0.6.4-dev_darwin_arm64.pkg
```

For Intel Macs, use `GOARCH=amd64`, the `darwin_amd64_v1` binary directories, and
`-arch amd64`. `--clean` replaces the previous `dist` directory. GitHub Actions
perform both native installer builds on macOS runners. Local snapshot creation
does not create a tag or release.
