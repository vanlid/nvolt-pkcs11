#!/usr/bin/env bash
# Fixture test for .github/scripts/refuse-run-binaries.sh with a fake gh (no
# network): a tag run with only app and smoke artifacts passes; any artifact
# named like a CLI binary or TPM module fails it.
# Run: .github/scripts/test-refuse-run-binaries.sh (also under /bin/bash 3.2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/refuse-run-binaries.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }

mkdir -p "$tmp/bin"
# Fake gh: `gh api --paginate <path> --jq ...` prints $FAKE_NAMES (one per
# line); FAKE_FAIL=1 fails; the path is logged.
cat >"$tmp/bin/gh" <<'G'
#!/usr/bin/env bash
set -eu
[ "$1 $2" = "api --paginate" ] || exit 9
printf '%s\n' "$3" >>"$FAKE_LOG"
[ -z "${FAKE_FAIL:-}" ] || { echo "HTTP 500" >&2; exit 1; }
printf '%s' "${FAKE_NAMES:-}" | tr ' ' '\n'
G
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" ATTEST_REPO=pqvolt/pqvolt FAKE_LOG="$tmp/gh.log"

run_case() { # DESC WANT(0|1) [env...]
  local desc=$1 want=$2; shift 2
  local rc=0
  env "$@" "$BASH" "$script" 42 >"$tmp/log" 2>&1 || rc=$?
  if [ "$want" = 0 ] && [ "$rc" = 0 ]; then ok "$desc"
  elif [ "$want" = 1 ] && [ "$rc" = 1 ]; then ok "$desc"
  else bad "$desc (exit $rc)"; cat "$tmp/log"; fi
}
apps="pqvolt-android-unsigned.apk pqvolt-ios.ipa smoke-linux-amd64 smoke-darwin-arm64"
run_case "app and smoke artifacts only: ok" 0 FAKE_NAMES="$apps"
if grep -qx "repos/pqvolt/pqvolt/actions/runs/42/artifacts?per_page=100" "$tmp/gh.log"; then ok "lists this run's artifacts"; else bad "artifact listing path"; fi
run_case "no artifacts at all: ok" 0 FAKE_NAMES=""
for n in pqvolt-linux-arm64-tpm-static pqvolt-linux-amd64 pqvolt-windows-arm64.exe pqvolt-darwin-arm64 pqvolt-se-darwin-arm64 \
  nvolt-windows-amd64.exe wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-windows-arm64-debug.dll; do
  run_case "a $n artifact fails the run" 1 FAKE_NAMES="$apps $n"
done
FAKE_NAMES="$apps pqvolt-linux-arm64-tpm-static" "$BASH" "$script" 42 >"$tmp/log" 2>&1 || true
if grep -q "pqvolt-linux-arm64-tpm-static" "$tmp/log"; then ok "the refusal names the artifact"; else bad "refusal text"; cat "$tmp/log"; fi
run_case "listing fails: refused" 1 FAKE_FAIL=1
rc=0; "$BASH" "$script" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "usage error exits 2"; else bad "usage exit $rc"; fi
rc=0; "$BASH" "$script" '42;x' >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then ok "run id '42;x' refused"; else bad "run id exit $rc"; fi

echo "refuse-run-binaries tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
