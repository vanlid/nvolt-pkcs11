#!/usr/bin/env bash
# swtpm-test.sh [--pins <versions.env>] [--] <cmd> [args...]
#
# Runs <cmd> inside a short-lived Linux container against a software TPM
# (swtpm/libtpms) and the wolfPKCS11 module built for it, so the TPM-gated
# tests (NVOLT_TEST_SWTPM / NVOLT_TEST_TPM) actually run without hardware.
# Mirrors the `tpm-swtpm` job in .github/workflows/ci.yml. Style follows
# scripts/softhsm-test.sh.
#
#   scripts/swtpm-test.sh go test -tags pkcs11 -run Swtpm -v ./internal/pkcs11/
#   scripts/swtpm-test.sh scripts/swtpm-ci-tests.sh        # everything CI runs
#   scripts/swtpm-test.sh bash                              # interactive shell (add -it via NVOLT_SWTPM_TTY=1)
#
# What the container provides (cwd = a writable copy of the repo at /work/src):
#   - swtpm listening on 127.0.0.1:2321 (server) / 2322 (ctrl), fresh state per
#     run, started `--flags not-need-init,startup-clear`.
#   - the module (TPM_INTERFACE=swtpm build/pkcs11/build-module.sh), copied to
#       $NVOLT_SWTPM_MODULE  (= internal/pkcs11/dist/module.bin, also the
#                             //go:embed path, so -tags "pkcs11 tpm_embed" works)
#     and its static archives at internal/pkcs11/dist/static (for -tags tpm_static).
#   - NVOLT_TEST_SWTPM=1 NVOLT_TEST_TPM=1, NVOLT_PKCS11_PIN=$NVOLT_SWTPM_PIN,
#     WOLFPKCS11_TOKEN_PATH and NVOLT_CONFIG in a fresh temp dir ($NVOLT_SWTPM_TMP).
#     The token store and the TPM state are created together and thrown away
#     together (key blobs are wrapped to that TPM's SRK, they are useless with
#     any other state).
#
# Module cache: the build (~2-4 min) is cached in $NVOLT_SWTPM_CACHE/<key>/,
# key = sha256(versions.env + build-module.sh + WOLF_DEBUG + arch). Change either
# file and the next run rebuilds; NVOLT_SWTPM_REBUILD=1 forces it.
#
# Wolf pins (e.g. the test/wolf-bump set for the item-17 ECDH work):
#   WOLF_PINS=/path/to/versions.env scripts/swtpm-test.sh <cmd>
#   scripts/swtpm-test.sh --pins /path/to/versions.env <cmd>
# builds THIS checkout's build-module.sh with that versions.env instead of
# build/pkcs11/versions.env (both feed the cache key, so the pin sets coexist).
# WOLF_BUILD_SCRIPT=/path/to/build-module.sh additionally swaps the build script
# (e.g. the wolf-bump branch's, if it carries build fixes this one lacks).
#
# A second, older module beside the main one (item 19 B: a token store written
# by wolfPKCS11 2.1, then opened by 2.2):
#   WOLF_PINS_OLD=/path/to/old-versions.env scripts/swtpm-test.sh <cmd>
# builds (and caches, same key scheme) that pin set with the same build script
# and exports its .so as NVOLT_SWTPM_MODULE_OLD (the slot also keeps its versions.env
# and build.log).
#
# Environment overrides:
#   WOLF_PINS             alternative versions.env (see above)
#   WOLF_PINS_OLD         versions.env of a second module -> NVOLT_SWTPM_MODULE_OLD
#   WOLF_BUILD_SCRIPT     alternative build-module.sh (see above)
#   NVOLT_SWTPM_REPO      checkout to mount and test (default: this script's repo),
#                         e.g. another worktree whose tests should run on this harness;
#                         its build/pkcs11/{versions.env,build-module.sh} are then the defaults
#   WOLF_DEBUG=1          DEBUG_WOLFTPM module (prints every TPM2 command; own cache key)
#   NVOLT_SWTPM_TARGET    TARGET for build-module.sh (e.g. linux-arm64: the release
#                         recipe's cross path, as the tpm-swtpm CI job builds it;
#                         default empty = native; own cache key)
#   NVOLT_SWTPM_PIN       token PIN exported as NVOLT_PKCS11_PIN (default 1234)
#   NVOLT_SWTPM_CACHE     module cache dir (default ~/dev/work/out/swtpm-cache)
#   NVOLT_SWTPM_REBUILD=1 ignore the cached module
#   NVOLT_SWTPM_BASE      base golang image (default golang:1.27.4-bookworm, = CI's Go)
#   NVOLT_SWTPM_PLATFORM  docker --platform (default: native; linux/amd64 on an
#                         arm64 Mac runs under emulation, slow but CI-identical arch)
#   NVOLT_SWTPM_TTY=1     allocate a TTY (-it), for `bash`
#   DOCKER                docker binary (default: docker on PATH)
#
# Image: a small derived image nvolt-swtpm-test:<hash> (base + swtpm, swtpm-tools,
# tpm2-tools, autotools) is built once and reused; it is rebuilt only when the
# package list below changes. Containers are --rm and killed by their own ID
# on interrupt; nothing else on the Docker host is touched.
#
# arm64 vs CI: on an Apple-silicon Mac the container is linux/arm64 (Debian
# bookworm: swtpm 0.7.1 / libtpms 0.9.x, gcc 12, glibc); CI is ubuntu-latest
# linux/amd64 (swtpm from Ubuntu's archive, a different libtpms/gcc). The wolf
# sources and build flags are identical; TPM behaviour comes from libtpms on
# both, so results should match, but the module binary/arch and the simulator
# version differ.
set -euo pipefail

PINS=${WOLF_PINS:-}
while [ "$#" -gt 0 ]; do
	case "$1" in
	--pins) PINS=$2; shift 2 ;;
	--pins=*) PINS=${1#--pins=}; shift ;;
	--) shift; break ;;
	*) break ;;
	esac
done
if [ "$#" -eq 0 ]; then
	echo "usage: $0 [--pins <versions.env>] [--] <cmd> [args...]" >&2
	exit 2
fi

DOCKER=${DOCKER:-docker}
command -v "$DOCKER" >/dev/null 2>&1 || PATH=/usr/local/bin:$PATH
BASE=${NVOLT_SWTPM_BASE:-golang:1.27.4-bookworm}
REPO=$(cd "${NVOLT_SWTPM_REPO:-$(dirname "$0")/..}" && pwd -P)
PINS=${PINS:-$REPO/build/pkcs11/versions.env}
BUILD_SCRIPT=${WOLF_BUILD_SCRIPT:-$REPO/build/pkcs11/build-module.sh}
CACHE=${NVOLT_SWTPM_CACHE:-$HOME/dev/work/out/swtpm-cache}
PIN=${NVOLT_SWTPM_PIN:-1234}
for f in "$PINS" "$BUILD_SCRIPT"; do
	[ -f "$f" ] || { echo "swtpm-test: $f not found" >&2; exit 2; }
done
PINS=$(cd "$(dirname "$PINS")" && pwd -P)/$(basename "$PINS")
PINS_OLD=${WOLF_PINS_OLD:-}
if [ -n "$PINS_OLD" ]; then
	[ -f "$PINS_OLD" ] || { echo "swtpm-test: $PINS_OLD not found" >&2; exit 2; }
	PINS_OLD=$(cd "$(dirname "$PINS_OLD")" && pwd -P)/$(basename "$PINS_OLD")
fi
BUILD_SCRIPT=$(cd "$(dirname "$BUILD_SCRIPT")" && pwd -P)/$(basename "$BUILD_SCRIPT")
# build-module.sh reads its C patch fragments from patches/ beside itself (item 24 B).
PATCHES=$(dirname "$BUILD_SCRIPT")/patches
mkdir -p "$PATCHES" 2>/dev/null || true
patches_sum() { if [ -d "$PATCHES" ]; then find "$PATCHES" -type f -print0 | LC_ALL=C sort -z | xargs -0 cat; fi; }

platform_args=()
arch=$(uname -m)
if [ -n "${NVOLT_SWTPM_PLATFORM:-}" ]; then
	platform_args=(--platform "$NVOLT_SWTPM_PLATFORM")
	arch=${NVOLT_SWTPM_PLATFORM//\//-}
fi
case "$arch" in arm64 | aarch64) arch=linux-arm64 ;; x86_64 | amd64) arch=linux-amd64 ;; esac

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -c1-16; }

# --- derived image -----------------------------------------------------------
dockerfile="FROM $BASE
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      swtpm swtpm-tools tpm2-tools autoconf automake libtool file perl iproute2 >/dev/null \\
 && rm -rf /var/lib/apt/lists/*"
IMAGE=nvolt-swtpm-test:$(printf '%s\n%s\n' "$dockerfile" "${NVOLT_SWTPM_PLATFORM:-native}" | sha)
if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
	echo "swtpm-test: building image $IMAGE (one-time)" >&2
	printf '%s\n' "$dockerfile" | "$DOCKER" build ${platform_args[@]+"${platform_args[@]}"} -q -t "$IMAGE" - >/dev/null
fi

# --- module cache key ----------------------------------------------------------
key=$({ cat "$PINS" "$BUILD_SCRIPT"; patches_sum; echo "WOLF_DEBUG=${WOLF_DEBUG:-0} $arch${NVOLT_SWTPM_TARGET:+ TARGET=$NVOLT_SWTPM_TARGET}"; } | sha)
mkdir -p "$CACHE"
CACHE=$(cd "$CACHE" && pwd -P)
slot="$arch-$key"
if [ "${NVOLT_SWTPM_REBUILD:-0}" = "1" ]; then rm -rf "${CACHE:?}/$slot"; fi
echo "swtpm-test: pins $PINS ($(grep -E '^WOLF[A-Z0-9]*_TAG=' "$PINS" | tr '\n' ' '))" >&2
echo "swtpm-test: module cache $CACHE/$slot$([ -f "$CACHE/$slot/.ok" ] && echo ' (hit)' || echo ' (miss, building)')" >&2

mounts=(-v "$REPO:/src:ro" -v "$CACHE:/cache" -v "$PINS:/pins/versions.env:ro" -v "$BUILD_SCRIPT:/pins/build-module.sh:ro" -v "$PATCHES:/pins/patches:ro")
slot_old=
if [ -n "$PINS_OLD" ]; then
	key_old=$({ cat "$PINS_OLD" "$BUILD_SCRIPT"; patches_sum; echo "WOLF_DEBUG=${WOLF_DEBUG:-0} $arch${NVOLT_SWTPM_TARGET:+ TARGET=$NVOLT_SWTPM_TARGET}"; } | sha)
	slot_old="$arch-$key_old"
	mounts+=(-v "$PINS_OLD:/pins-old/versions.env:ro")
	echo "swtpm-test: old module pins $PINS_OLD ($(grep -E '^WOLF[A-Z0-9]*_TAG=' "$PINS_OLD" | tr '\n' ' ')) cache $CACHE/$slot_old$([ -f "$CACHE/$slot_old/.ok" ] && echo ' (hit)' || echo ' (miss, building)')" >&2
fi
goproxy="https://proxy.golang.org,direct"
if command -v go >/dev/null 2>&1; then
	hostmod=$(go env GOMODCACHE 2>/dev/null || true)
	if [ -n "$hostmod" ] && [ -d "$hostmod/cache/download" ]; then
		mounts+=(-v "$hostmod/cache/download:/hostmod:ro")
		goproxy="file:///hostmod,$goproxy"
	fi
fi
tty_args=()
[ "${NVOLT_SWTPM_TTY:-0}" = "1" ] && tty_args=(-it)
# NVOLT_SWTPM_RC1=<released rc1 wolfpkcs11-tpm-linux-<arch>.so> (item 24 C,
# swtpm-ci-tests.sh legacy): mounted read-only, exported as NVOLT_RC1_MODULE.
rc1_env=()
if [ -n "${NVOLT_SWTPM_RC1:-}" ]; then
	mounts+=(-v "$(cd "$(dirname "$NVOLT_SWTPM_RC1")" && pwd -P)/$(basename "$NVOLT_SWTPM_RC1"):/rc1/module.so:ro")
	rc1_env=(-e NVOLT_RC1_MODULE=/rc1/module.so)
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
# build_slot <cache slot dir> <versions.env>
build_slot() {
	local slot=$1 pins=$2
	[ -f "$slot/.ok" ] && return 0
	# Stage build-module.sh next to the chosen versions.env (it sources the
	# versions.env beside itself), build into a private dir, then publish it to
	# the cache atomically.
	local b
	b=$(mktemp -d /cache/.build-XXXXXX)
	mkdir -p "$b/repo/build/pkcs11"
	cp /pins/build-module.sh "$b/repo/build/pkcs11/"
	cp -r /pins/patches "$b/repo/build/pkcs11/patches"
	cp "$pins" "$b/repo/build/pkcs11/versions.env"
	chmod +x "$b/repo/build/pkcs11/build-module.sh"
	if ! TARGET="$SWTPM_TARGET" TPM_INTERFACE=swtpm STATIC_ARCHIVES="$b/out/static" \
		"$b/repo/build/pkcs11/build-module.sh" "$b/out/libwolfpkcs11.so" >"$b/build.log" 2>&1; then
		tail -60 "$b/build.log" >&2; echo "swtpm-test: module build failed (log: $b/build.log)" >&2; exit 1
	fi
	cp "$pins" "$b/out/versions.env"
	cp "$b/build.log" "$b/out/build.log"
	touch "$b/out/.ok"
	rm -rf "$slot"; mv "$b/out" "$slot" 2>/dev/null || true; rm -rf "$b"
	[ -f "$slot/.ok" ] || { echo "swtpm-test: cache publish failed" >&2; exit 1; }
}
slot=/cache/$SWTPM_SLOT
build_slot "$slot" /pins/versions.env
if [ -n "$SWTPM_SLOT_OLD" ]; then
	build_slot "/cache/$SWTPM_SLOT_OLD" /pins-old/versions.env
	export NVOLT_SWTPM_MODULE_OLD="/cache/$SWTPM_SLOT_OLD/libwolfpkcs11.so"
	echo "swtpm-test: old module $(grep -E "^WOLF[A-Z0-9]*_TAG=" "/cache/$SWTPM_SLOT_OLD/versions.env" | tr "\n" " ")" >&2
fi

# Writable copy of the checkout (the repo mount is read-only, and the cgo/embed
# paths want the module under internal/pkcs11/dist).
mkdir -p /work/src
tar -C /src --exclude=./.git --exclude=./bin -cf - . | tar -C /work/src -xf -
mkdir -p /work/src/internal/pkcs11/dist
cp "$slot/libwolfpkcs11.so" /work/src/internal/pkcs11/dist/module.bin
cp -r "$slot/static" /work/src/internal/pkcs11/dist/static

export NVOLT_SWTPM_TMP=$(mktemp -d /tmp/nvolt-swtpm.XXXXXX)
mkdir -p "$NVOLT_SWTPM_TMP/tpm" "$NVOLT_SWTPM_TMP/token" "$NVOLT_SWTPM_TMP/config"
swtpm socket --tpm2 --tpmstate dir="$NVOLT_SWTPM_TMP/tpm" \
	--server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
	--flags not-need-init,startup-clear --log file="$NVOLT_SWTPM_TMP/swtpm.log" &
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/2321) 2>/dev/null && break; sleep 0.1; done
(exec 3<>/dev/tcp/127.0.0.1/2321) 2>/dev/null || { echo "swtpm-test: swtpm did not start" >&2; cat "$NVOLT_SWTPM_TMP/swtpm.log" >&2; exit 1; }

export NVOLT_TEST_SWTPM=1 NVOLT_TEST_TPM=1
# Test binaries may open the built-in wolfPKCS11-TPM module (internal/testguard):
# the TPM here is swtpm.
export NVOLT_TEST_BUILTIN_MODULE=1
export NVOLT_SWTPM_MODULE=/work/src/internal/pkcs11/dist/module.bin
export WOLFPKCS11_TOKEN_PATH="$NVOLT_SWTPM_TMP/token" NVOLT_CONFIG="$NVOLT_SWTPM_TMP/config"
export NVOLT_PKCS11_PIN="$SWTPM_PIN" NVOLT_SWTPM_PIN="$SWTPM_PIN"
echo "swtpm-test: swtpm up; module $(grep -E "^WOLF[A-Z0-9]*_TAG=" "$slot/versions.env" | tr "\n" " ")" >&2
cd /work/src
"$@"'

"$DOCKER" run --rm --cidfile "$cidfile" ${tty_args[@]+"${tty_args[@]}"} ${platform_args[@]+"${platform_args[@]}"} \
	"${mounts[@]}" \
	-e GOFLAGS=-buildvcs=false \
	-e GOPROXY="$goproxy" \
	-e GOTOOLCHAIN=local \
	-e SWTPM_SLOT="$slot" \
	-e SWTPM_SLOT_OLD="$slot_old" \
	-e SWTPM_PIN="$PIN" \
	-e SWTPM_TARGET="${NVOLT_SWTPM_TARGET:-}" \
	-e WOLF_DEBUG="${WOLF_DEBUG:-0}" \
	-e NVOLT_SWTPM_ITER -e NVOLT_SWTPM_GOROUTINES ${rc1_env[@]+"${rc1_env[@]}"} \
	"$IMAGE" bash -c "$inner" swtpm-test "$@"
