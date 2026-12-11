#!/usr/bin/env bash
# Fixture test for .github/scripts/wolf-pins.sh: local upstream repos
# (WOLF_GIT_BASE), no network. Also checks that track-releases.yml writes
# versions.env only through the script. Run: .github/scripts/test-wolf-pins.sh
# (also under /bin/bash 3.2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
script="$here/wolf-pins.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }

# Upstreams: wolfssl (annotated tags), wolfTPM and wolfPKCS11 (lightweight).
mkrepo() { # NAME TAG... : one commit per tag
  local d="$tmp/base/$1.git" t
  git init -q "$d"
  shift
  for t in "$@"; do
    git -C "$d" -c user.name=t -c user.email=t@t commit -q --allow-empty -m "$t"
    case $d in
      */wolfssl.git) git -C "$d" -c user.name=t -c user.email=t@t tag -a -m "$t" "$t" ;;
      *) git -C "$d" tag "$t" ;;
    esac
  done
}
mkrepo wolfssl v5.9.4-stable v5.9.6-stable
mkrepo wolfTPM v4.2.0 v4.3.0
mkrepo wolfPKCS11 v2.2.0-stable
c() { git -C "$tmp/base/$1.git" rev-parse "$2^{commit}"; }
export WOLF_GIT_BASE="file://$tmp/base"

start() { # a versions.env pinned at the first tags
  cat >"$tmp/v.env" <<EOV
WOLFSSL_TAG=v5.9.4-stable
WOLFSSL_COMMIT=$(c wolfssl v5.9.4-stable)
WOLFTPM_TAG=v4.2.0
WOLFTPM_COMMIT=$(c wolfTPM v4.2.0)
WOLFPKCS11_TAG=v2.2.0-stable
WOLFPKCS11_COMMIT=$(c wolfPKCS11 v2.2.0-stable)
FORK_BUILD=7
EOV
}
val() { sed -n "s/^$1=//p" "$tmp/v.env"; }
run() { # WANT(0|1) DESC TAGS...
  local want=$1 desc=$2 rc=0
  shift 2
  cp "$tmp/v.env" "$tmp/before"
  "$BASH" "$script" "$tmp/v.env" "$@" >"$tmp/log" 2>&1 || rc=$?
  if [ "$want" = 0 ] && [ "$rc" = 0 ]; then ok "$desc"
  elif [ "$want" = 1 ] && [ "$rc" = 1 ]; then
    if cmp -s "$tmp/before" "$tmp/v.env"; then ok "$desc"; else bad "$desc (file changed on a refusal)"; fi
  else bad "$desc (exit $rc)"; cat "$tmp/log"; fi
}

start
run 0 "bump wolfSSL (annotated) and wolfTPM" v5.9.6-stable v4.3.0 v2.2.0-stable
if [ "$(val WOLFSSL_TAG)" = v5.9.6-stable ] && [ "$(val WOLFSSL_COMMIT)" = "$(c wolfssl v5.9.6-stable)" ]; then ok "wolfSSL tag + peeled commit"; else bad "wolfSSL pin"; cat "$tmp/v.env"; fi
if [ "$(val WOLFTPM_TAG)" = v4.3.0 ] && [ "$(val WOLFTPM_COMMIT)" = "$(c wolfTPM v4.3.0)" ]; then ok "wolfTPM tag + commit"; else bad "wolfTPM pin"; fi
if [ "$(val WOLFPKCS11_COMMIT)" = "$(c wolfPKCS11 v2.2.0-stable)" ]; then ok "unchanged wolfPKCS11 keeps its commit"; else bad "wolfPKCS11 pin"; fi
if [ "$(val FORK_BUILD)" = 8 ]; then ok "FORK_BUILD + 1"; else bad "FORK_BUILD $(val FORK_BUILD)"; fi
# The output loads as the build script loads it.
# shellcheck source=/dev/null
if ( set -u; source "$tmp/v.env"; [[ $WOLFTPM_COMMIT =~ ^[0-9a-f]{40}$ ]] ); then ok "sourceable"; else bad "not sourceable"; fi

start
run 1 "an unknown tag is refused" v5.9.9-stable v4.2.0 v2.2.0-stable
run 1 "a tag with odd characters is refused" 'v5;rm' v4.2.0 v2.2.0-stable
run 1 "an empty tag is refused" "" v4.2.0 v2.2.0-stable
sed -i.bak '/^WOLFTPM_COMMIT=/d' "$tmp/v.env"
run 1 "a kept tag without a pinned commit is refused" v5.9.4-stable v4.2.0 v2.2.0-stable
start
WOLF_GIT_BASE="file://$tmp/nowhere" run 1 "ls-remote failing is refused" v5.9.6-stable v4.2.0 v2.2.0-stable
rc=0; "$BASH" "$script" "$tmp/v.env" a b >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "usage exits 2"; else bad "usage exit $rc"; fi

# The real versions.env is exactly what the script writes (same layout).
cp "$root/build/pkcs11/versions.env" "$tmp/real.env"
# shellcheck source=/dev/null
fb=$( source "$tmp/real.env"; echo "$FORK_BUILD" )
sed -i.bak "s/^FORK_BUILD=.*/FORK_BUILD=$((fb - 1))/" "$tmp/real.env"
# shellcheck source=/dev/null
tags=$( source "$root/build/pkcs11/versions.env"; echo "$WOLFSSL_TAG $WOLFTPM_TAG $WOLFPKCS11_TAG" )
# shellcheck disable=SC2086 # three words
if "$BASH" "$script" "$tmp/real.env" $tags >/dev/null && cmp -s "$tmp/real.env" "$root/build/pkcs11/versions.env"; then
  ok "versions.env has the script's layout"
else bad "versions.env differs from the script's layout"; diff "$tmp/real.env" "$root/build/pkcs11/versions.env" || true; fi

# track-releases.yml writes versions.env only through this script.
wf="$root/.github/workflows/track-releases.yml"
if grep -q '\.github/scripts/wolf-pins\.sh build/pkcs11/versions\.env' "$wf" && ! grep -q "printf 'WOLFSSL_TAG" "$wf"; then
  ok "track-releases.yml bumps through wolf-pins.sh"
else bad "track-releases.yml writes versions.env itself"; fi

# M3 of the rc1 review: release.yml unpacks llvm-mingw only after its sha256
# matched the pinned one.
rel="$root/.github/workflows/release.yml"
if grep -Eq '^  LLVM_MINGW_SHA256: "[0-9a-f]{64}"$' "$rel" &&
  grep -q 'echo "${LLVM_MINGW_SHA256}  /tmp/llvm-mingw.tar.xz" | sha256sum -c -' "$rel" &&
  [ "$(grep -n 'sha256sum -c -' "$rel" | head -1 | cut -d: -f1)" -lt "$(grep -n 'tar -xJf /tmp/llvm-mingw.tar.xz' "$rel" | cut -d: -f1)" ]; then
  ok "release.yml checks the llvm-mingw sha256 before unpacking"
else bad "release.yml llvm-mingw pin"; fi

echo "wolf-pins tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
