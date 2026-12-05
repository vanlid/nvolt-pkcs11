#!/usr/bin/env bash
# Tests .github/scripts/wolf-vulns.sh against saved (trimmed) real release notes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/../../.github/scripts/wolf-vulns.sh"
fx="$here/testdata"
fail=0
check() { # desc cond
  if eval "$2"; then echo "ok   - $1"; else echo "FAIL - $1"; fail=1; fi
}
o594=$("$script" "$fx/wolfssl-v5.9.4-stable.notes.md")
o592=$("$script" "$fx/wolfssl-v5.9.2-stable.notes.md")
opk=$("$script" "$fx/wolfpkcs11-v2.2.0-stable.notes.md")
check "wolfSSL 5.9.4 lists CVE-2026-93302" 'grep -q CVE-2026-93302 <<<"$o594"'
check "wolfSSL 5.9.4 lists 5 entries"          '[ "$(grep -c "^\* \[" <<<"$o594")" -eq 5 ]'
check "wolfSSL 5.9.4 stops at next heading" '! grep -q "New Features" <<<"$o594"'
check "wolfSSL 5.9.4 excludes the heading"  '! grep -q "^## Vulnerabilities" <<<"$o594"'
check "wolfSSL 5.9.2 lists CVE-2026-11310"  'grep -q CVE-2026-11310 <<<"$o592"'
check "wolfSSL 5.9.2 stops at next heading" '! grep -q "Enhancements" <<<"$o592"'
check "wolfPKCS11 2.2.0 (no section) empty" '[ -z "$opk" ]'
# section without any CVE id -> empty
tmp=$(mktemp); printf '## Vulnerabilities\n\nNone.\n\n## Other\nx\n' > "$tmp"
check "section without CVE ids is empty"    '[ -z "$("$script" "$tmp")" ]'
# @mention neutralised
printf '## Vulnerabilities\n* CVE-2026-0001 thanks @someone\n' > "$tmp"
out=$("$script" "$tmp")
check "@mentions are neutralised"           '! grep -q "@s" <<<"$out"'
# '#' inside a code fence does not end the section
printf '## Vulnerabilities\n* CVE-2026-0001\n```\n# not a heading\n```\nmore\n## Next\nz\n' > "$tmp"
out=$("$script" "$tmp")
check "fenced # does not end the section"   'grep -q "^more" <<<"$out"'
rm -f "$tmp"
exit $fail
