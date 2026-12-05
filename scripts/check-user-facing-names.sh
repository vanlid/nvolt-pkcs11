#!/usr/bin/env bash
# Lists every "nvolt" (any case) in the files people read and fails when one
# is not covered by the allowlist (rc2 item 28 E). The product is pqvolt; the
# allowlist (scripts/user-facing-names.allow) holds the names that must stay
# nvolt (the KEEP list in docs/superpowers/notes/2026-12-rulings-and-ledger.md,
# "rc2 item 28 (KEEP list)"), each with its reason.
#
# Usage: scripts/check-user-facing-names.sh [--all] [--root DIR] [--allow FILE]
#   --all    also print the allowed mentions (tagged "ok"), not only new ones
#   --root   repository root to scan (default: this script's repository)
#   --allow  allowlist file (default: <root>/scripts/user-facing-names.allow)
# Exit 0: no mention outside the allowlist. Exit 1: new mentions (listed as
# path:line: text). Exit 2: usage or allowlist error.
#
# What is scanned (user-facing text):
#   - Go/Swift sources outside tests: cmd/, internal/, pkg/, tools/ (help,
#     prompts, errors, hints); not *_test.go, testdata/, internal/hsmtest,
#     internal/tools (developer fixtures), internal/compat (pins only)
#   - install.sh, Makefile, SECURITY.md, docs/*.md (not docs/README.md, see
#     below), build/pkcs11/README.md, deploy/signer/ (not its tests),
#     .github/workflows/*.yml
# Comment-only lines and trailing comments ("// ..." in Go/Swift, "# ..." in
# shell/YAML/Makefile/Dockerfile/conf) are not user-facing and are skipped.
# Markdown is checked in full.
#
# Not scanned:
#   - scripts/ (developer and CI tooling), tests, testdata, docs/superpowers/
#     (design notes and the ledger), LICENSE (never changed), go.mod
#   - TODO(item 28a): README.md, docs/*.html and docs/README.md are being
#     rewritten by item 28a; add them to the scan list once that is merged.
#   - TODO(item 28 C apps): mobile/ is being renamed by the Mac agent; add the
#     app sources (UI strings) once that is merged.
#
# Allowlist format, one entry per line ("#" lines and blank lines ignored):
#   <path glob> :: <ERE> :: <reason>
# The glob matches the repository-relative path ("*" = any characters except
# "/", "**" = any characters). Every match of the ERE (case-sensitive) is
# removed from a line of a matching file before the line is checked; what is
# left must not contain "nvolt" in any case. The output is sorted, so runs are
# deterministic.
set -euo pipefail
export LC_ALL=C

root=""
allow=""
all=0
while [ $# -gt 0 ]; do
	case "$1" in
	--all) all=1 ;;
	--root)
		[ $# -ge 2 ] || { echo "--root needs a directory" >&2; exit 2; }
		root=$2
		shift
		;;
	--allow)
		[ $# -ge 2 ] || { echo "--allow needs a file" >&2; exit 2; }
		allow=$2
		shift
		;;
	-h | --help)
		sed -n '2,14p' "$0"
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 2
		;;
	esac
	shift
done

if [ -z "$root" ]; then
	root=$(cd "$(dirname "$0")/.." && pwd)
fi
[ -d "$root" ] || { echo "no such directory: $root" >&2; exit 2; }
[ -n "$allow" ] || allow="$root/scripts/user-facing-names.allow"
[ -f "$allow" ] || { echo "allowlist not found: $allow" >&2; exit 2; }

cd "$root"

# The scan list, repository-relative, sorted.
list_files() {
	local d
	for d in cmd internal pkg tools; do
		[ -d "$d" ] || continue
		find "$d" \( -name testdata -o -path internal/hsmtest -o -path internal/tools \
			-o -path internal/compat \) -prune -o \
			-type f \( -name '*.go' -o -name '*.swift' \) ! -name '*_test.go' -print
	done
	for f in install.sh Makefile SECURITY.md build/pkcs11/README.md; do
		[ -f "$f" ] && echo "$f"
	done
	if [ -d docs ]; then
		find docs -maxdepth 1 -type f -name '*.md' ! -name README.md -print
	fi
	if [ -d deploy/signer ]; then
		find deploy/signer -path deploy/signer/tests -prune -o -type f -print
	fi
	if [ -d .github/workflows ]; then
		find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \) -print
	fi
}

files=()
while IFS= read -r f; do
	files+=("$f")
done < <(list_files | sed 's|^\./||' | sort -u)

if [ ${#files[@]} -eq 0 ]; then
	echo "check-user-facing-names: nothing to scan under $root" >&2
	exit 2
fi

# One awk pass: the allowlist first (FILENAME == allowlist), then every file.
out=$(awk -v allowfile="$allow" -v showall="$all" '
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
# glob -> anchored ERE: "**" any chars, "*" any chars but "/", "?" one char.
function glob2re(g,   out, i, c) {
	out = "^"
	for (i = 1; i <= length(g); i++) {
		c = substr(g, i, 1)
		if (c == "*" && substr(g, i + 1, 1) == "*") { out = out ".*"; i++ }
		else if (c == "*") out = out "[^/]*"
		else if (c == "?") out = out "[^/]"
		else if (index(".+()[]{}^$|\\", c)) out = out "\\" c
		else out = out c
	}
	return out "$"
}
function kind(path) {
	if (path ~ /\.(go|swift)$/) return "slash"
	if (path ~ /\.md$/) return "none"
	return "hash"
}
FNR == 1 { cur = FILENAME; k = kind(cur) }
cur == allowfile {
	line = $0
	if (line ~ /^[ \t]*(#|$)/) next
	n = split(line, parts, / :: /)
	if (n != 3 || trim(parts[1]) == "" || trim(parts[2]) == "" || trim(parts[3]) == "") {
		printf "ALLOWLIST-ERROR %s:%d: want \"<glob> :: <ERE> :: <reason>\"\n", allowfile, FNR
		bad = 1
		next
	}
	na++
	aglob[na] = glob2re(trim(parts[1]))
	are[na] = trim(parts[2])
	aline[na] = FNR
	next
}
{
	text = $0
	if (k == "slash") {
		if (text ~ /^[ \t]*\/\//) next
		sub(/[ \t]\/\/[ \t].*$/, "", text)
		sub(/[ \t]\/\/$/, "", text)
	} else if (k == "hash") {
		if (text ~ /^[ \t]*#/) next
		sub(/[ \t]#[ \t].*$/, "", text)
	}
	if (tolower(text) !~ /nvolt/) next
	rest = text
	for (i = 1; i <= na; i++) {
		if (cur !~ aglob[i]) continue
		before = rest
		gsub(are[i], "", rest)
		if (rest != before) used[i] = 1
	}
	if (tolower(rest) ~ /nvolt/) {
		printf "NEW %s:%d: %s\n", cur, FNR, trim($0)
	} else if (showall == 1) {
		printf "ok  %s:%d: %s\n", cur, FNR, trim($0)
	}
}
END {
	for (i = 1; i <= na; i++)
		if (!used[i]) printf "UNUSED %s:%d\n", allowfile, aline[i]
	if (bad) exit 2
}
' "$allow" "${files[@]}") || {
	printf '%s\n' "$out" | grep '^ALLOWLIST-ERROR' >&2 || true
	exit 2
}

new=$(printf '%s\n' "$out" | grep -c '^NEW ' || true)
if [ "$all" -eq 1 ]; then
	printf '%s\n' "$out" | grep -E '^(ok  |NEW )' || true
else
	printf '%s\n' "$out" | grep '^NEW ' || true
fi
# Unused entries are only a hint (a fixed mention leaves its entry behind).
printf '%s\n' "$out" | grep '^UNUSED ' | sed 's/^UNUSED /warning: allowlist entry never matched: /' >&2 || true

if [ "$new" -gt 0 ]; then
	echo "check-user-facing-names: $new line(s) name nvolt outside the allowlist ($allow)." >&2
	echo "Say pqvolt in user-facing text, or add a specific allowlist entry with its KEEP reason." >&2
	exit 1
fi
echo "check-user-facing-names: OK (${#files[@]} files scanned)" >&2
