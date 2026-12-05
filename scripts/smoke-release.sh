#!/usr/bin/env bash
# smoke-release.sh DIR TARGET VERSION OUTDIR
#
# Smoke-tests every release artifact of one target (rc2 item 27 B) on its
# native runner, with scripts/smoke-artifact.sh, and writes one record per
# artifact to OUTDIR: <artifact>.smoke with
#   result=pass|fail   sha256=<hex of the tested file>   target=   load=   runner=
# release.yml's github-release job checks the records against the files it
# publishes (scripts/check-smoke-results.sh): a failed, missing or stale
# record blocks the release.
#
# DIR is what actions/download-artifact wrote (files found by name at any
# depth). TARGET is <os>-<arch> (linux-amd64, linux-arm64, windows-amd64,
# windows-arm64, darwin-amd64, darwin-arm64). Artifacts per target:
#   pqvolt-<target>[.exe]            required; --version VERSION; module load:
#                                    embedded (linux/windows), no-embedded
#                                    (darwin); software + hybrid round trip;
#                                    a TPM round trip if the runner has a TPM
#   pqvolt-<target>-no-pkcs11-static if built; stub load; round trip
#   pqvolt-<target>-tpm-static       if built; module load auto; round trip
#   wolfpkcs11-tpm-<target>[-debug].{so,dll}
#                                    if built; loaded by pqvolt-<target>
# Also writes OUTDIR/summary.md (a table for the job summary). Exit 0 when
# every artifact found passed, 1 otherwise (or when the primary binary is
# missing), 2 on usage errors.
# SMOKE_ARTIFACT overrides the per-artifact script (fixture tests).
set -uo pipefail

if [ "$#" -ne 4 ] || [ -z "$1" ] || [ -z "$2" ] || [ -z "$3" ] || [ -z "$4" ]; then
	echo "usage: $0 DIR TARGET VERSION OUTDIR" >&2
	exit 2
fi
dir=$1 target=$2 version=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
smoke=${SMOKE_ARTIFACT:-$here/smoke-artifact.sh}
[ -d "$dir" ] || { echo "smoke-release: $dir is not a directory" >&2; exit 2; }
case "$target" in
linux-amd64 | linux-arm64) exe='' modext=so primary_load=embedded ;;
windows-amd64 | windows-arm64) exe=.exe modext=dll primary_load=embedded ;;
darwin-amd64 | darwin-arm64) exe='' modext='' primary_load=no-embedded ;;
*) echo "smoke-release: unknown target $target" >&2; exit 2 ;;
esac
mkdir -p "$out"

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}
# find_one NAME: the single file called NAME under DIR ("" if none; fails on
# duplicates).
find_one() {
	local m=()
	while IFS= read -r -d '' f; do m+=("$f"); done < <(find "$dir" -type f -name "$1" -print0)
	if [ "${#m[@]}" -gt 1 ]; then
		echo "smoke-release: ${#m[@]} copies of $1 under $dir" >&2
		return 1
	fi
	printf '%s' "${m[0]:-}"
}

runner="$(uname -s) $(uname -m)${RUNNER_NAME:+ ($RUNNER_NAME)}"
status=0
rows=()

# smoke NAME FILE ARGS...: run the smoke test of FILE (published as NAME)
# and write its record.
smoke() {
	local name=$1 file=$2 log result load tpm
	shift 2
	log="$out/$name.log"
	echo "::group::smoke $name"
	if "$smoke" "$@" >"$log" 2>&1; then result=pass; else result=fail; status=1; fi
	cat "$log"
	echo "::endgroup::"
	load=$(sed -n 's/^SMOKE-LOAD: //p' "$log" | tr -d '\r' | head -1)
	tpm=$(sed -n 's/^SMOKE-TPM: //p' "$log" | tr -d '\r' | head -1)
	{
		echo "result=$result"
		echo "sha256=$(sha256 "$file")"
		echo "target=$target"
		echo "version=$version"
		echo "load=${load:-n/a}"
		echo "tpm=${tpm:-n/a}"
		echo "runner=$runner"
	} >"$out/$name.smoke"
	rows+=("| \`$name\` | $result | ${load:-n/a} | ${tpm:-n/a} |")
	echo "smoke $name: $result (load: ${load:-n/a})"
}

primary_name=pqvolt-$target$exe
primary=$(find_one "$primary_name") || exit 1
if [ -z "$primary" ]; then
	echo "smoke-release: $primary_name not found under $dir; refusing" >&2
	rows+=("| \`$primary_name\` | MISSING | | |")
	status=1
else
	extra=()
	# A runner that exposes a TPM (rc2 item 27 D) also gets the TPM key +
	# tpm sealer round trip, in a temp token store.
	[ "$primary_load" = embedded ] && extra=(--tpm-if-present embedded)
	smoke "$primary_name" "$primary" --version "$version" --load "$primary_load" ${extra[@]+"${extra[@]}"} "$primary"
fi

for variant in no-pkcs11-static tpm-static; do
	name=pqvolt-$target-$variant
	f=$(find_one "$name") || { status=1; continue; }
	[ -n "$f" ] || continue
	case "$variant" in no-pkcs11-static) l=stub ;; tpm-static) l=auto ;; esac
	smoke "$name" "$f" --version "$version" --load "$l" "$f"
done

if [ -n "$modext" ]; then
	for name in "wolfpkcs11-tpm-$target.$modext" "wolfpkcs11-tpm-$target-debug.$modext"; do
		f=$(find_one "$name") || { status=1; continue; }
		[ -n "$f" ] || continue
		if [ -z "$primary" ]; then
			rows+=("| \`$name\` | not tested (no $primary_name to load it) | | |")
			status=1
			continue
		fi
		smoke "$name" "$f" --load "module:$f" --no-roundtrip "$primary"
	done
fi

{
	echo "### Smoke tests: $target ($runner)"
	echo
	echo "| Artifact | Result | Module load | TPM round trip |"
	echo "|---|---|---|---|"
	printf '%s\n' "${rows[@]}"
} >"$out/summary.md"
cat "$out/summary.md"
exit $status
