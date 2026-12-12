#!/usr/bin/env bash
# Extract the "Vulnerabilities" section from a wolf* GitHub release-notes file.
#
# usage: wolf-vulns.sh NOTES_FILE
#
# Prints the section body (heading excluded) on stdout, only when it exists
# AND mentions at least one CVE id; otherwise prints nothing. Always exits 0
# for well-formed input, so callers test for empty output.
#
# The notes are untrusted text: output is capped, and "@" is followed by a
# zero-width space so a note cannot ping users/teams from a PR body. The
# caller must keep the result in a file / env var, never in a ${{ }} splice.
set -euo pipefail

notes="${1:?usage: wolf-vulns.sh NOTES_FILE}"
max_chars="${WOLF_VULNS_MAX_CHARS:-20000}"

section=$(awk '
  /^[[:space:]]*(```|~~~)/ { fence = !fence; if (insec) print; next }
  !fence && /^#{1,6}[[:space:]]+/ {
    h = $0; sub(/^#+[[:space:]]+/, "", h); sub(/[[:space:]#]+$/, "", h)
    if (insec) exit
    if (tolower(h) ~ /^(security )?vulnerabilit(y|ies)/) insec = 1
    next
  }
  insec { print }
' "$notes" | tr -d '\r')

# No CVE id anywhere in the section -> not security-relevant for our purposes.
# Here-string, not a pipe: with pipefail, grep -q exiting at the first match
# can fail the writer (SIGPIPE) and turn a match into "no CVE".
if ! grep -Eq 'CVE-[0-9]{4}-[0-9]{4,}' <<<"$section"; then
  exit 0
fi

printf '%s\n' "$section" \
  | sed -e '/./,$!d' \
  | sed -e 's/@/@\xe2\x80\x8b/g' \
  | head -c "$max_chars"
echo
