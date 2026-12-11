.PHONY: build test lint fmt clean install module build-embedded install-embedded build-pkcs11 build-tpm pqvolt-se nvolt-se nvolt-alias

# Build the binary (pqvolt; `nvolt` is kept as an alias, see nvolt-alias).
# Every CLI build carries nethttpomithttp2 (user ruling 4, 2026-12-11: net/http
# without HTTP/2; self-update downloads over HTTP/1.1), like release.yml.
build:
	go build -tags nethttpomithttp2 -o bin/pqvolt ./cmd/pqvolt
	@ln -sf pqvolt bin/nvolt

# bin/nvolt -> pqvolt symlink, so scripts and docs that call `nvolt` keep working.
nvolt-alias:
	@ln -sf pqvolt bin/nvolt

# Build the macOS Secure Enclave helper (Swift 6, CryptoKit) to bin/pqvolt-se.
# pqvolt looks for it next to its own executable, then in PATH (pqvolt-se
# first, then the old name nvolt-se), so install it next to pqvolt.
pqvolt-se:
	@mkdir -p bin
	swiftc -swift-version 6 -O -o bin/pqvolt-se tools/pqvolt-se/main.swift

# Old target name.
nvolt-se: pqvolt-se

# Compile the self-contained wolfPKCS11 module to the //go:embed path.
# Set TPM_INTERFACE=swtpm to build without TPM hardware (CI/testing).
module:
	build/pkcs11/build-module.sh

# Build pqvolt with the wolfPKCS11 module embedded (requires `make module` first).
build-embedded:
	go build -tags "pkcs11 tpm_embed nethttpomithttp2" -o bin/pqvolt ./cmd/pqvolt
	@ln -sf pqvolt bin/nvolt

# Install pqvolt (and the nvolt alias) WITH the embedded TPM module to GOBIN, in one command: build the
# module blob, then `go install` it from this checkout. This is the only way to
# `go install` the embedded variant — the `@latest` form can't work because
# module.bin is a gitignored build artifact the module proxy never sees.
install-embedded: module
	go install -tags "pkcs11 tpm_embed nethttpomithttp2" ./cmd/pqvolt ./cmd/nvolt

# Build pqvolt with dynamic PKCS#11 support (-tags pkcs11): purego dlopen/
# LoadLibrary, cgo-free. Reaches external tokens (OpenSC/YubiKey) on Linux,
# Windows and macOS. Add tpm_embed (after `make module`) to also bundle
# the bundled TPM module: go build -tags "pkcs11 tpm_embed" ...
build-pkcs11:
	go build -tags "pkcs11 nethttpomithttp2" -o bin/pqvolt ./cmd/pqvolt
	@ln -sf pqvolt bin/nvolt

# Build the fully-static pqvolt-tpm-static binary (cgo, musl libc, TPM only,
# Linux only). Requires prebuilt wolfPKCS11 static archives first:
#   STATIC_ARCHIVES=internal/pkcs11/dist/static TPM_INTERFACE=devtpm build/pkcs11/build-module.sh /dev/null
# then a musl C compiler as CC (e.g. CC=musl-gcc make build-tpm).
build-tpm:
	CGO_ENABLED=1 go build -tags "tpm_static netgo osusergo nethttpomithttp2" \
		-ldflags '-linkmode external -extldflags "-static"' \
		-o bin/pqvolt-tpm-static ./cmd/pqvolt

# Run tests
test:
	go test -v -race -coverprofile=coverage.out ./...

# Run linter
lint:
	golangci-lint run ./...

# Format code
fmt:
	gofmt -s -w .
	goimports -w .

# Clean build artifacts. To reset a dev identity use `pqvolt machine forget <id>` (never rm ~/.nvolt).
clean:
	rm -rf bin/
	rm -f coverage.out

# Install dependencies
deps:
	go mod download
	go mod tidy

# Install the binary locally (pqvolt, plus nvolt built from cmd/nvolt as the alias)
install:
	go install ./cmd/pqvolt ./cmd/nvolt

# Run all checks (format, lint, test)
check: fmt lint test

# Development build with race detector
dev:
	go build -race -o bin/pqvolt-dev ./cmd/pqvolt
