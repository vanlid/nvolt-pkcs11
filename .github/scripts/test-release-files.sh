#!/usr/bin/env bash
# Fixture test for .github/scripts/release-files.sh: fake download-artifact
# dirs; asserts the flat file set, the Windows alias, the NOTICE, SHA256SUMS
# (sorted, verifies) and that two runs give byte-identical SHA256SUMS (the
# attest and github-release jobs must agree). Run: .github/scripts/test-release-files.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
script="$here/release-files.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$root"

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

# mkbin DIR NAME...: download-artifact layout DIR/<name>/<name>
mkbin() {
  local d=$1; shift
  for n in "$@"; do
    mkdir -p "$d/$n"
    printf 'content of %s\n' "$n" > "$d/$n/$n"
  done
}
assets=(pqvolt-linux-amd64 pqvolt-windows-amd64.exe pqvolt-windows-arm64.exe pqvolt-darwin-arm64
  wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-windows-amd64.dll pqvolt-android-unsigned.apk pqvolt-ios.ipa)
mkbin "$tmp/bin" "${assets[@]}"

$BASH "$script" "$tmp/bin" "$tmp/up1" >/dev/null
"$script" "$tmp/bin" "$tmp/up2" >/dev/null

check "two runs give identical SHA256SUMS" cmp -s "$tmp/up1/SHA256SUMS" "$tmp/up2/SHA256SUMS"
for a in "${assets[@]}" install.sh wolfpkcs11-NOTICE.txt nvolt-windows-amd64.exe nvolt-windows-arm64.exe; do
  check "has $a" test -f "$tmp/up1/$a"
done
check "originals are copied, not moved" test -f "$tmp/bin/pqvolt-linux-amd64/pqvolt-linux-amd64"
check "windows alias is byte-identical" cmp -s "$tmp/up1/pqvolt-windows-arm64.exe" "$tmp/up1/nvolt-windows-arm64.exe"
check "no unix nvolt alias" test ! -e "$tmp/up1/nvolt-linux-amd64"
check "install.sh is executable" test -x "$tmp/up1/install.sh"
check "install.sh is this tree's" cmp -s install.sh "$tmp/up1/install.sh"
# shellcheck source=build/pkcs11/versions.env
source build/pkcs11/versions.env
check "NOTICE names the pinned wolfSSL" grep -q "wolfSSL     ${WOLFSSL_TAG} " "$tmp/up1/wolfpkcs11-NOTICE.txt"
check "NOTICE names the pinned wolfSSL commit" grep -q "${WOLFSSL_COMMIT}" "$tmp/up1/wolfpkcs11-NOTICE.txt"

names=$(awk '{print $2}' "$tmp/up1/SHA256SUMS")
want=$(cd "$tmp/up1" && for f in *; do [ "$f" = SHA256SUMS ] || echo "$f"; done | LC_ALL=C sort)
check "SHA256SUMS lists every file once, C-sorted, not itself" test "$names" = "$want"
if command -v sha256sum >/dev/null 2>&1; then
  check "SHA256SUMS verifies" bash -c "cd '$tmp/up1' && sha256sum -c --quiet SHA256SUMS"
else
  check "SHA256SUMS verifies" bash -c "cd '$tmp/up1' && shasum -a 256 -c --quiet SHA256SUMS"
fi

# A changed asset changes SHA256SUMS (the github-release digest check bites).
mkbin "$tmp/bin2" "${assets[@]}"
echo tampered >> "$tmp/bin2/pqvolt-linux-amd64/pqvolt-linux-amd64"
"$script" "$tmp/bin2" "$tmp/up3" >/dev/null
check "a changed asset changes SHA256SUMS" bash -c "! cmp -s '$tmp/up1/SHA256SUMS' '$tmp/up3/SHA256SUMS'"

# Errors: duplicate name, non-empty upload dir, usage.
mkbin "$tmp/dup/a" pqvolt-linux-amd64
mkbin "$tmp/dup/b" pqvolt-linux-amd64
check "duplicate file name is refused" bash -c "! '$script' '$tmp/dup' '$tmp/up4' 2>/dev/null"
check "non-empty upload dir is refused" bash -c "! '$script' '$tmp/bin' '$tmp/up1' 2>/dev/null"
rc=0; "$script" "$tmp/bin" >/dev/null 2>&1 || rc=$?
check "usage error exits 2" test "$rc" -eq 2

# release.yml: the attest and github-release jobs download the same artifact
# patterns (smoke records aside), so both build the same SHA256SUMS. A drift
# would only show at tag time, as a refused publish.
patterns_of() { # JOB WORKFLOW
  awk -v job="$1" '
    /^  [A-Za-z0-9_-]+:$/ { injob = ($1 == job ":") }
    injob && $1 == "pattern:" && $2 !~ /^smoke-/ { print $2 }
    injob && $1 == "name:" && $2 ~ /^pqvolt-/ { print "name " $2 }
    injob && /refuse-run-binaries\.sh/ { print "refuse-run-binaries" }' "$2" | LC_ALL=C sort
}
same_patterns() { # WORKFLOW
  local pa pg
  pa=$(patterns_of attest "$1") pg=$(patterns_of github-release "$1")
  [ -n "$pa" ] && [ "$pa" = "$pg" ]
}
check "attest and github-release download the same patterns" same_patterns .github/workflows/release.yml
sed '/^  attest:$/,/^  upload-to-r2:$/ s/pattern: wolfpkcs11-\*$/pattern: wolfpkcs11-tpm-*/' \
  .github/workflows/release.yml >"$tmp/drift.yml"
if grep -q 'pattern: wolfpkcs11-tpm-\*$' "$tmp/drift.yml" && ! same_patterns "$tmp/drift.yml"; then
  ok "a pattern drift is detected"
else
  bad "a pattern drift is not detected"
fi

# M1 (rc1 review): on tags both jobs take the app files by exact name and
# refuse a run that built CLI binaries or modules.
tagdl() { patterns_of "$1" .github/workflows/release.yml | tr '\n' ' '; }
for job in attest github-release; do
  check "$job: tag run takes the apps by exact name and refuses run binaries" \
    test "$(tagdl "$job")" = "name pqvolt-android-unsigned.apk name pqvolt-ios.ipa pqvolt-* refuse-run-binaries wolfpkcs11-* "
done
sed '/^  github-release:$/,/^  signer-trigger:$/ s/name: pqvolt-ios.ipa$/name: pqvolt-ios-x.ipa/' \
  .github/workflows/release.yml >"$tmp/drift2.yml"
if grep -q 'name: pqvolt-ios-x.ipa$' "$tmp/drift2.yml" && ! same_patterns "$tmp/drift2.yml"; then
  ok "an app name drift is detected"
else
  bad "an app name drift is not detected"
fi

echo "release-files tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
