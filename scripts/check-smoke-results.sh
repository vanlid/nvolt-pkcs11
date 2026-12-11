#!/usr/bin/env bash
# check-smoke-results.sh BINDIR SMOKEDIR
#
# Fail-closed smoke gate of release.yml's github-release job (rc2 item 27 B,
# next to scripts/check-release-assets.sh). Every runnable asset about to be
# published from BINDIR (files found by name at any depth):
#   pqvolt-{linux,windows,darwin}-<arch>[...]  (CLI binaries, every variant)
#   pqvolt-se-darwin-<arch>                     (macOS Secure Enclave helper)
#   wolfpkcs11-tpm-<target>[-debug].{so,dll}    (standalone TPM modules)
# must have exactly one smoke record SMOKEDIR/**/<name>.smoke written by
# scripts/smoke-release.sh on its native runner, with result=pass and the
# sha256 of the very file in BINDIR (a record of other bytes does not count).
# App files (.apk/.ipa) are not runtime-tested here (their CI tests are the
# android/ios jobs) and are not checked.
#
# Exit 0 when every runnable asset passed, 1 (listing each problem)
# otherwise, also when BINDIR holds no runnable asset at all; 2 on usage
# errors.
set -euo pipefail

if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
	echo "usage: $0 BINDIR SMOKEDIR" >&2
	exit 2
fi
bindir=$1 smokedir=$2
for d in "$bindir" "$smokedir"; do
	[ -d "$d" ] || { echo "check-smoke-results: $d is not a directory" >&2; exit 2; }
done

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

assets=()
while IFS= read -r -d '' f; do
	case "$(basename "$f")" in
	pqvolt-linux-* | pqvolt-darwin-* | pqvolt-windows-* | pqvolt-se-darwin-*) assets+=("$f") ;;
	wolfpkcs11-tpm-*.so | wolfpkcs11-tpm-*.dll) assets+=("$f") ;;
	esac
done < <(find "$bindir" -type f -print0 | sort -z)

if [ "${#assets[@]}" -eq 0 ]; then
	echo "check-smoke-results: no runnable assets under $bindir; refusing to publish" >&2
	exit 1
fi

bad=0
for f in "${assets[@]}"; do
	name=$(basename "$f")
	recs=()
	while IFS= read -r -d '' r; do recs+=("$r"); done < <(find "$smokedir" -type f -name "$name.smoke" -print0)
	if [ "${#recs[@]}" -eq 0 ]; then
		echo "NOT SMOKE-TESTED: $name"
		bad=$((bad + 1))
		continue
	fi
	if [ "${#recs[@]}" -gt 1 ]; then
		echo "DUPLICATE RECORD: $name (${#recs[@]} records)"
		bad=$((bad + 1))
		continue
	fi
	result=$(sed -n 's/^result=//p' "${recs[0]}" | tr -d '\r' | head -1)
	want=$(sed -n 's/^sha256=//p' "${recs[0]}" | tr -d '\r' | head -1)
	got=$(sha256 "$f")
	if [ "$result" != pass ]; then
		echo "SMOKE FAILED: $name (result=${result:-none})"
		bad=$((bad + 1))
	elif [ "$want" != "$got" ]; then
		echo "STALE RECORD: $name (tested $want, publishing $got)"
		bad=$((bad + 1))
	else
		echo "ok: $name ($(sed -n 's/^load=//p' "${recs[0]}" | head -1))"
	fi
done

if [ "$bad" -ne 0 ]; then
	echo "check-smoke-results: $bad of ${#assets[@]} runnable assets not smoke-tested on their runner; refusing to publish" >&2
	exit 1
fi
echo "check-smoke-results: all ${#assets[@]} runnable assets passed their smoke tests"
