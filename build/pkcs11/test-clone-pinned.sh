#!/usr/bin/env bash
# Fixture test for build/pkcs11/clone-pinned.sh: a local git repo with tags
# (lightweight and annotated), no network. Run: build/pkcs11/test-clone-pinned.sh
# (also under /bin/bash 3.2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }

up="$tmp/upstream"
git init -q "$up"
git -C "$up" -c user.name=t -c user.email=t@t commit -q --allow-empty -m one
c1=$(git -C "$up" rev-parse HEAD)
git -C "$up" tag v1
git -C "$up" -c user.name=t -c user.email=t@t tag -a -m annotated v1-annotated
git -C "$up" -c user.name=t -c user.email=t@t commit -q --allow-empty -m two
c2=$(git -C "$up" rev-parse HEAD)

# run DESC WANT(0|1) TAG COMMIT: clone_pinned in a subshell (it exits on error)
run() {
  local desc=$1 want=$2 rc=0
  rm -rf "$tmp/out"
  (
    # shellcheck source=build/pkcs11/clone-pinned.sh
    source "$here/clone-pinned.sh"
    clone_pinned demo "file://$up" "$3" "$4" "$tmp/out"
  ) >"$tmp/log" 2>&1 || rc=$?
  if [ "$want" = 0 ] && [ "$rc" = 0 ]; then ok "$desc"
  elif [ "$want" = 1 ] && [ "$rc" = 1 ]; then ok "$desc"
  else bad "$desc (exit $rc)"; cat "$tmp/log"; fi
}
run "tag at its pinned commit" 0 v1 "$c1"
run "annotated tag at its pinned commit" 0 v1-annotated "$c1"
run "tag moved (pinned commit is another one)" 1 v1 "$c2"
if grep -q "is at $c1, but versions.env pins $c2" "$tmp/log"; then ok "the refusal names both commits"; else bad "refusal text"; cat "$tmp/log"; fi
run "no commit pinned" 1 v1 ""
run "short commit" 1 v1 "${c1:0:12}"
run "uppercase commit" 1 v1 "$(printf '%s' "$c1" | tr 'a-f' 'A-F')"
run "unknown tag" 1 v9 "$c1"

# versions.env carries a commit for every tag, and build-module.sh clones
# every wolf component through clone_pinned (never a bare git clone).
root=$(cd "$here/../.." && pwd)
pins_ok() {
  # shellcheck source=/dev/null
  source "$root/build/pkcs11/versions.env"
  local v t c
  for v in WOLFSSL WOLFTPM WOLFPKCS11; do
    t="${v}_TAG" c="${v}_COMMIT"
    [[ -n "${!t:-}" && "${!c:-}" =~ ^[0-9a-f]{40}$ ]] || return 1
  done
}
if (pins_ok); then ok "versions.env pins a commit next to each tag"; else bad "versions.env lacks a commit"; fi
if grep -nE '^[[:space:]]*git clone' "$root/build/pkcs11/build-module.sh" >/dev/null; then
  bad "build-module.sh has a bare git clone"; grep -nE '^[[:space:]]*git clone' "$root/build/pkcs11/build-module.sh"
else ok "build-module.sh clones only through clone_pinned"; fi
n=$(grep -c 'clone_pinned ' "$root/build/pkcs11/build-module.sh" || true)
if [ "$n" -ge 6 ]; then ok "six clone_pinned calls (3 components x 2 build paths)"; else bad "$n clone_pinned calls"; fi

echo "clone-pinned tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
