#!/usr/bin/env bash
# Cache key for a gomobile bind output (rc2 CI speed): prints one hex digest
# that changes whenever anything the bind of ./pkg/mobile is built from changes.
#
#   .github/scripts/mobile-bind-key.sh <label> [extra file]...
#
# Hashed (by git blob id, no checkout mtimes involved):
#   - <label>: the caller's toolchain identity and bind flags, e.g. target,
#     androidapi, NDK version, `java -version`, `xcodebuild -version`;
#   - `go version`, go.mod, go.sum (all external modules, incl. golang.org/x/mobile
#     that gomobile/gobind come from, are pinned by go.sum);
#   - every non-test file directly in each repo directory ./pkg/mobile imports
#     (go list -deps for the host, android/arm64 and ios/arm64, so a file or an
#     import used only under one GOOS is covered too) and their embedded files;
#   - the extra files (the build script that runs the bind).
# A dependency outside the repo comes from the module cache, covered by go.sum.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <label> [extra file]..." >&2; exit 2; }
label=$1
shift
root=$(git rev-parse --show-toplevel)
cd "$root"

fmt='{{if not .Standard}}{{.Dir}}/{{range .EmbedFiles}}{{"\n"}}{{$.Dir}}/{{.}}{{end}}{{end}}'
{
	go list -deps -f "$fmt" ./pkg/mobile
	GOOS=android GOARCH=arm64 CGO_ENABLED=1 go list -deps -f "$fmt" ./pkg/mobile
	GOOS=ios GOARCH=arm64 CGO_ENABLED=1 go list -deps -f "$fmt" ./pkg/mobile
} | tr -d '\r' | LC_ALL=C sort -u >"${TMPDIR:-/tmp}/mobile-bind-deps.$$"
trap 'rm -f "${TMPDIR:-/tmp}/mobile-bind-deps.$$"' EXIT

files() {
	local line rel
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		case "$line" in "$root"/*) ;; *) continue ;; esac
		rel=${line#"$root"/}
		case "$rel" in
		*/) # a package directory: its own files, not subdirectories, no tests
			find "$rel" -maxdepth 1 -type f ! -name '*_test.go' ;;
		*) echo "$rel" ;;
		esac
	done <"${TMPDIR:-/tmp}/mobile-bind-deps.$$"
	echo go.mod
	echo go.sum
	for f in "$@"; do echo "$f"; done
}

{
	printf 'label %s\n' "$label"
	go version
	files "$@" | sed 's|^\./||' | LC_ALL=C sort -u | while IFS= read -r f; do
		[ -f "$f" ] || { echo "mobile-bind-key: missing $f" >&2; exit 1; }
		printf '%s %s\n' "$(git hash-object -- "$f")" "$f"
	done
} | git hash-object --stdin
