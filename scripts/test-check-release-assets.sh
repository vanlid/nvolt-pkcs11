#!/usr/bin/env bash
# Fixture test for scripts/check-release-assets.sh (rc2 item 25 A).
# Builds download-artifact-shaped folders in a temp dir and checks the gate's
# exit code for passing and failing cases. Run: scripts/test-check-release-assets.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check="$here/check-release-assets.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

primary=(pqvolt-linux-amd64 pqvolt-linux-arm64 pqvolt-windows-amd64.exe
  pqvolt-windows-arm64.exe pqvolt-darwin-amd64 pqvolt-darwin-arm64
  pqvolt-se-darwin-amd64 pqvolt-se-darwin-arm64)
modules=(wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-linux-arm64.so
  wolfpkcs11-tpm-windows-amd64.dll wolfpkcs11-tpm-windows-arm64.dll)
debug=(wolfpkcs11-tpm-linux-amd64-debug.so wolfpkcs11-tpm-linux-arm64-debug.so
  wolfpkcs11-tpm-windows-amd64-debug.dll wolfpkcs11-tpm-windows-arm64-debug.dll)
extras=(pqvolt-linux-amd64-no-pkcs11-static pqvolt-linux-arm64-tpm-static
  pqvolt-android-unsigned.apk pqvolt-ios.ipa)

# mkfix NAME FILE... : download-artifact layout, binaries/<f>/<f>, non-empty.
mkfix() {
  local d="$tmp/$1"
  shift
  mkdir -p "$d"
  local f
  for f in "$@"; do
    mkdir -p "$d/$f"
    printf 'x' >"$d/$f/$f"
  done
  echo "$d"
}

# expect CODE DESC DIR VERSION
expect() {
  local want=$1 desc=$2 d=$3 v=$4 got=0
  "$check" "$d" "$v" >"$tmp/out.log" 2>&1 || got=$?
  if [ "$got" -eq "$want" ]; then
    echo "PASS: $desc (exit $got)"
    pass=$((pass + 1))
  else
    echo "FAIL: $desc (want exit $want, got $got)"
    sed 's/^/    /' "$tmp/out.log"
    fail=$((fail + 1))
  fi
}

TAG=v1.0.25.2-rc2
DEV=dev

d=$(mkfix tag-full "${primary[@]}" "${modules[@]}" "${extras[@]}")
expect 0 "tag: all primary binaries + modules" "$d" "$TAG"

d=$(mkfix tag-no-extras "${primary[@]}" "${modules[@]}")
expect 0 "tag: best-effort extras may be missing" "$d" "$TAG"

d=$(mkfix dev-full "${primary[@]}" "${modules[@]}" "${debug[@]}" "${extras[@]}")
expect 0 "dev: all primary binaries + modules + debug modules" "$d" "$DEV"

d=$(mkfix dev-no-debug "${primary[@]}" "${modules[@]}")
expect 1 "dev: debug modules missing" "$d" "$DEV"

d=$(mkfix tag-no-winarm "${primary[@]:0:3}" "${primary[@]:4}" "${modules[@]}")
expect 1 "tag: pqvolt-windows-arm64.exe missing" "$d" "$TAG"

d=$(mkfix tag-no-se "${primary[@]:0:7}" "${modules[@]}")
expect 1 "tag: pqvolt-se-darwin-arm64 missing" "$d" "$TAG"

d=$(mkfix tag-no-module "${primary[@]}" "${modules[@]:0:3}")
expect 1 "tag: wolfpkcs11-tpm-windows-arm64.dll missing" "$d" "$TAG"

d=$(mkfix dev-no-module "${primary[@]}" "${modules[@]:1}" "${debug[@]}")
expect 1 "dev: wolfpkcs11-tpm-linux-amd64.so missing" "$d" "$DEV"

d=$(mkfix tag-empty "${primary[@]}" "${modules[@]}")
: >"$d/pqvolt-linux-amd64/pqvolt-linux-amd64"
expect 1 "tag: empty binary" "$d" "$TAG"

d=$(mkfix tag-dup "${primary[@]}" "${modules[@]}")
mkdir -p "$d/other" && printf 'y' >"$d/other/pqvolt-darwin-arm64"
expect 1 "tag: duplicate binary" "$d" "$TAG"

d=$(mkfix tag-only-extras "${extras[@]}")
expect 1 "tag: only best-effort assets (all pkcs11 builds failed)" "$d" "$TAG"

d=$(mkfix empty)
expect 1 "dev: nothing downloaded" "$d" "$DEV"

# Flattened folder (as the collect step produces) passes too.
mkdir -p "$tmp/flat"
for f in "${primary[@]}" "${modules[@]}"; do printf 'x' >"$tmp/flat/$f"; done
expect 0 "tag: flattened folder" "$tmp/flat" "$TAG"

expect 2 "usage: missing version" "$tmp/flat" ""
expect 2 "usage: not a directory" "$tmp/does-not-exist" "$TAG"

# The missing names are listed.
d=$(mkfix tag-list "${primary[@]:1}" "${modules[@]}")
"$check" "$d" "$TAG" >"$tmp/list.log" 2>&1 || true
if grep -qx 'MISSING: pqvolt-linux-amd64' "$tmp/list.log"; then
  echo "PASS: missing asset is named"
  pass=$((pass + 1))
else
  echo "FAIL: missing asset is not named"
  fail=$((fail + 1))
fi

echo "check-release-assets tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
