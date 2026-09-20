.DEFAULT_GOAL := check
GO ?= go
GOLANGCI_LINT ?= golangci-lint
GORELEASER ?= goreleaser
VERSION ?= 0.6.4-dev

.PHONY: check test race vet lint fmt fmt-check snapshot release-check
check: fmt-check lint test vet release-check

test:
	$(GO) test ./...
race:
	$(GO) test -race -shuffle=on -count=1 ./...
vet:
	$(GO) vet ./...
	$(GO) -C internal/compat/pkcs8 vet ./...
lint:
	$(GOLANGCI_LINT) run ./...
	cd internal/compat/pkcs8 && $(GOLANGCI_LINT) run ./...
fmt:
	$(GOLANGCI_LINT) fmt
	cd internal/compat/pkcs8 && $(GOLANGCI_LINT) fmt
fmt-check:
	@test -z "$$(gofmt -l cmd internal)" || { gofmt -l cmd internal; exit 1; }
release-check:
	$(GORELEASER) check
snapshot: release-check
	GORELEASER_CURRENT_TAG=v$(VERSION) $(GORELEASER) release --snapshot --clean --skip=publish
