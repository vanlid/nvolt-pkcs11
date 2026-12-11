#!/usr/bin/env bash
# Build-tag check (rc2 item 27 I follow-up). One script for the pre-commit hook
# (--staged) and the CI job `build-tags` (--all).
#
#   --staged  exit 0 at once unless a .go/go.mod/go.sum file is staged; else
#             gofmt on the staged .go files (index content), then the vets.
#   --all     gofmt on every tracked .go file, then the vets.
#
# The vets cover every tag set the releases build (release.yml matrix `tags:`;
# dev and release binaries are the same build; every set carries
# nethttpomithttp2, user ruling 4 2026-12-11). Each cgo-free set is vetted for
# linux, darwin and windows with CGO_ENABLED=0; tpm_static (cgo, linux) needs
# the wolf static archives + headers (internal/pkcs11/dist/static, produced by
# build/pkcs11/build-module.sh) and a C compiler, and is skipped with a note
# when those are absent. The tpm_embed sets need internal/pkcs11/dist/module.bin
# (git-ignored); a placeholder is supplied through `go vet -overlay`, so no
# file is ever created in the tree.
set -u

mode="${1:-}"
case "$mode" in
--staged | --all) ;;
*)
	echo "usage: $0 --staged | --all" >&2
	exit 2
	;;
esac

root=$(git rev-parse --show-toplevel) || exit 2
cd "$root" || exit 2

if [ "$mode" = "--staged" ]; then
	staged=$(git diff --cached --name-only --diff-filter=ACMR)
	if ! printf '%s\n' "$staged" | grep -Eq '(\.go|(^|/)go\.mod|(^|/)go\.sum)$'; then
		exit 0
	fi
fi

start=$(date +%s)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/check-build-tags.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT
status=0

# --- gofmt -------------------------------------------------------------------
unformatted=""
if [ "$mode" = "--staged" ]; then
	for f in $(printf '%s\n' "$staged" | grep '\.go$'); do
		if [ -n "$(git show ":$f" | gofmt -l 2>&1)" ]; then
			unformatted="$unformatted $f"
		fi
	done
else
	unformatted=$(git ls-files '*.go' | while read -r f; do
		[ -f "$f" ] && printf '%s\n' "$f"
	done | xargs gofmt -l 2>&1)
fi
if [ -n "$unformatted" ]; then
	echo "FAIL gofmt: not formatted (run gofmt -w):"
	printf '%s\n' "$unformatted" | tr ' ' '\n' | sed '/^$/d; s/^/  /'
	status=1
else
	echo "ok   gofmt"
fi

# --- tag sets ------------------------------------------------------------------
overlay=""
if [ -f internal/pkcs11/embed_on.go ] && [ ! -f internal/pkcs11/dist/module.bin ]; then
	: >"$tmp/module.bin"
	printf '{"Replace":{"%s/internal/pkcs11/dist/module.bin":"%s/module.bin"}}\n' "$root" "$tmp" >"$tmp/overlay.json"
	overlay="-overlay=$tmp/overlay.json"
fi

# Tag sets of the releases: none | pkcs11 | pkcs11 tpm_embed, each with
# nethttpomithttp2. (tpm_static is handled separately below.) The untagged
# build (go install without tags) is compiled and vetted by go test ./....
h2=nethttpomithttp2
tagsets=("$h2" "pkcs11 $h2" "pkcs11 tpm_embed $h2")
oses="linux darwin windows"

# run_vet <index> <label> <goos> <cgo> <tags>
run_vet() {
	(
		# shellcheck disable=SC2086
		GOOS="$3" CGO_ENABLED="$4" go vet $overlay -tags "$5" ./... >"$tmp/$1.out" 2>&1
		echo $? >"$tmp/$1.rc"
	)
}

n=0
labels=()
static_skip=""
for ts in "${tagsets[@]}"; do
	for os in $oses; do
		labels[n]="$os tags=[${ts:-none}]"
		run_vet "$n" "${labels[n]}" "$os" 0 "$ts" &
		n=$((n + 1))
		while [ "$(jobs -r | wc -l)" -ge 4 ]; do sleep 0.05; done
	done
done

# tpm_static: cgo, linux only; the wolf archives/headers and a C compiler must exist.
if [ "$(go env GOOS)" = linux ]; then
	if [ -f internal/pkcs11/dist/static/include/wolfpkcs11/pkcs11.h ] && command -v "${CC:-cc}" >/dev/null 2>&1; then
		for ts in "tpm_static netgo osusergo $h2"; do
			labels[n]="linux tags=[$ts] cgo"
			run_vet "$n" "${labels[n]}" linux 1 "$ts" &
			n=$((n + 1))
			while [ "$(jobs -r | wc -l)" -ge 4 ]; do sleep 0.05; done
		done
	else
		static_skip="no wolf headers"
	fi
else
	static_skip="host is not linux; tpm_static is a linux cgo build"
fi
wait

i=0
while [ "$i" -lt "$n" ]; do
	if [ "$(cat "$tmp/$i.rc" 2>/dev/null)" = 0 ]; then
		echo "ok   go vet ${labels[i]}"
	else
		echo "FAIL go vet ${labels[i]}"
		sed 's/^/  /' "$tmp/$i.out"
		status=1
	fi
	i=$((i + 1))
done
if [ -n "$static_skip" ]; then
	echo "skip go vet tags=[tpm_static netgo osusergo $h2]: skipped ($static_skip)"
fi

echo "build-tags check: $([ $status = 0 ] && echo passed || echo FAILED) in $(($(date +%s) - start)) s"
exit $status
