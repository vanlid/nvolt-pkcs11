#!/usr/bin/env bash
# Fixture test of scripts/check-build-tags.sh in a temp git repo.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/check-build-tags.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-build-tags.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q .
git config user.email t@example.invalid
git config user.name t
cat >go.mod <<'M'
module example.invalid/fx

go 1.21
M
cat >main.go <<'M'
package main

func main() {}
M
git add -A
git commit -qm init
fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. clean tree passes
"$script" --all >out.txt 2>&1 || { cat out.txt; fail "clean tree must pass"; }
grep -q 'ok   go vet linux tags=\[nethttpomithttp2\]' out.txt || fail "no per-set line"

# 2. --staged with no Go files staged returns 0 immediately and prints nothing
echo hi >notes.txt
git add notes.txt
out=$("$script" --staged) || fail "--staged without Go files must exit 0"
[ -z "$out" ] || fail "--staged without Go files must be silent, got: $out"

# 3. unused import under pkcs11 tpm_embed: fails naming that tag set, other sets pass
cat >dev.go <<'M'
//go:build pkcs11 && tpm_embed

package main

import "strings"
M
git add dev.go
if "$script" --staged >out.txt 2>&1; then cat out.txt; fail "unused import must fail"; fi
grep -q 'FAIL go vet linux tags=\[pkcs11 tpm_embed nethttpomithttp2\]' out.txt || { cat out.txt; fail "failure must name the tag set"; }
grep -q 'ok   go vet linux tags=\[nethttpomithttp2\]' out.txt || fail "untagged set should still pass"
grep -q 'ok   go vet linux tags=\[pkcs11 nethttpomithttp2\]' out.txt || fail "pkcs11 set should still pass"
grep -q 'imported and not used' out.txt || fail "compiler message missing"

# 4. gofmt failure is reported
git rm -qf --cached dev.go
rm dev.go
printf 'package main\nfunc  f( ) {}\n' >bad.go
git add bad.go
if "$script" --all >out.txt 2>&1; then fail "unformatted file must fail"; fi
grep -q 'FAIL gofmt' out.txt || fail "gofmt failure not reported"
echo "check-build-tags fixture tests passed"
