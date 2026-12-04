#!/usr/bin/env bash
# softhsm-test.sh <cmd> [args...]
#
# Runs <cmd> inside a short-lived Linux container (golang image + softhsm2 +
# opensc) with the repository mounted read-only at /src and
# NVOLT_TEST_PKCS11_MODULE pointing at the container's libsofthsm2.so, so the
# PKCS#11 integration tests (build tag `pkcs11`, internal/hsmtest.Provision)
# actually run instead of skipping. Mirrors the SoftHSM pass in
# .github/workflows/ci.yml (CGO_ENABLED=0, NVOLT_PKCS11_PIN=1234).
#
#   scripts/softhsm-test.sh go test -tags pkcs11 ./internal/keyprovider/ ./internal/pkcs11/
#
# Environment overrides:
#   NVOLT_SOFTHSM_IMAGE  golang image (default golang:1.27.4-bookworm, matching CI)
#   DOCKER               docker binary (default: docker on PATH)
#
# The container is started with --rm and killed by its own container ID on
# interrupt; nothing else on the Docker host is touched. Module downloads are
# served from the host's GOMODCACHE (mounted read-only, used as a file://
# GOPROXY in front of proxy.golang.org) into a container-local cache.
set -euo pipefail

if [ "$#" -eq 0 ]; then
	echo "usage: $0 <cmd> [args...]" >&2
	exit 2
fi

DOCKER=${DOCKER:-docker}
IMAGE=${NVOLT_SOFTHSM_IMAGE:-golang:1.27.4-bookworm}
REPO=$(cd "$(dirname "$0")/.." && pwd -P)

mounts=(-v "$REPO:/src:ro")
goproxy="https://proxy.golang.org,direct"
if command -v go >/dev/null 2>&1; then
	hostmod=$(go env GOMODCACHE 2>/dev/null || true)
	if [ -n "$hostmod" ] && [ -d "$hostmod/cache/download" ]; then
		mounts+=(-v "$hostmod/cache/download:/hostmod:ro")
		goproxy="file:///hostmod,$goproxy"
	fi
fi

tmp=$(mktemp -d)
cidfile="$tmp/cid"
cleanup() {
	if [ -s "$cidfile" ]; then
		"$DOCKER" kill "$(cat "$cidfile")" >/dev/null 2>&1 || true
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

# shellcheck disable=SC2016 # expanded inside the container
inner='set -euo pipefail
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq softhsm2 opensc >/dev/null
MODULE=$(ls /usr/lib/softhsm/libsofthsm2.so /usr/lib/*/softhsm/libsofthsm2.so 2>/dev/null | head -1)
if [ -z "$MODULE" ]; then echo "softhsm-test: libsofthsm2.so not found" >&2; exit 1; fi
export NVOLT_TEST_PKCS11_MODULE="$MODULE" NVOLT_PKCS11_PIN=1234
cd /src
exec "$@"'

"$DOCKER" run --rm --cidfile "$cidfile" \
	"${mounts[@]}" \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false \
	-e GOPROXY="$goproxy" \
	-e GOTOOLCHAIN=local \
	"$IMAGE" bash -c "$inner" softhsm-test "$@"
