#!/usr/bin/env bash
# tpm2pkcs11-test.sh: run scripts/tpm2pkcs11-ci-tests.sh (rc2 item 24 G) in a
# short-lived Debian bookworm container (swtpm + tpm2-abrmd + tpm2-pkcs11),
# with a writable copy of this checkout. Mirrors the tpm2-pkcs11 CI job.
#
#   scripts/tpm2pkcs11-test.sh
#   NVOLT_TPM2_UBUNTU=26.04 scripts/tpm2pkcs11-test.sh   # the ubuntu-latest runner's packages
#
# Image nvolt-tpm2pkcs11-test:<hash> is built once (package list below).
# NVOLT_TPM2_UBUNTU=<version> uses ubuntu:<version> with the Go toolchain
# copied from the golang image (Ubuntu's own package names: t64 suffixes).
set -euo pipefail
DOCKER=${DOCKER:-docker}
command -v "$DOCKER" >/dev/null 2>&1 || PATH=/usr/local/bin:$PATH
BASE=${NVOLT_SWTPM_BASE:-golang:1.27.4-bookworm}
REPO=$(cd "$(dirname "$0")/.." && pwd -P)
pkgs="swtpm swtpm-tools tpm2-tools tpm2-abrmd libtpm2-pkcs11-1 libtpm2-pkcs11-tools libtss2-tcti-tabrmd0 dbus"
if [ -n "${NVOLT_TPM2_UBUNTU:-}" ]; then
	dockerfile="FROM ubuntu:$NVOLT_TPM2_UBUNTU
COPY --from=$BASE /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/root/go/bin:\$PATH
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      $pkgs libtss2-tcti-swtpm0t64 ca-certificates >/dev/null \\
 && rm -rf /var/lib/apt/lists/*"
else
	dockerfile="FROM $BASE
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      $pkgs libtss2-tcti-swtpm0 >/dev/null \\
 && rm -rf /var/lib/apt/lists/*"
fi
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -c1-16; }
IMAGE=nvolt-tpm2pkcs11-test:$(printf '%s\n' "$dockerfile" | sha)
if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
	echo "tpm2pkcs11-test: building image $IMAGE (one-time)" >&2
	printf '%s\n' "$dockerfile" | "$DOCKER" build -q -t "$IMAGE" - >/dev/null
fi
goproxy="https://proxy.golang.org,direct"
mounts=(-v "$REPO:/src:ro")
if command -v go >/dev/null 2>&1; then
	hostmod=$(go env GOMODCACHE 2>/dev/null || true)
	if [ -n "$hostmod" ] && [ -d "$hostmod/cache/download" ]; then
		mounts+=(-v "$hostmod/cache/download:/hostmod:ro")
		goproxy="file:///hostmod,$goproxy"
	fi
fi
"$DOCKER" run --rm "${mounts[@]}" -e GOFLAGS=-buildvcs=false -e GOPROXY="$goproxy" -e GOTOOLCHAIN=local \
	"$IMAGE" bash -c 'mkdir -p /work/src && tar -C /src --exclude=./.git --exclude=./bin -cf - . | tar -C /work/src -xf - && cd /work/src && scripts/tpm2pkcs11-ci-tests.sh'
