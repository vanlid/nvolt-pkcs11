#!/usr/bin/env bash
# Fixture test for .github/scripts/promote-fetch.sh with a fake gh (no
# network): the develop run's CLI binaries and TPM modules are taken only
# when the run is release.yml on develop at the commit and successful, each
# file's attestation verifies for that commit and names its sha256; debug
# modules are dropped; anything else is refused.
# Run: .github/scripts/test-promote-fetch.sh (also under /bin/bash 3.2).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/promote-fetch.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
commit=5b1e9b1c0ffee0000000000000000000000000aa
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }

mkdir -p "$tmp/bin"
# Fake gh. FAKE_* env vars shape its answers; artifacts come from $FAKE_ARTS.
cat >"$tmp/bin/gh" <<'G'
#!/usr/bin/env bash
set -eu
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
case "$1" in
api)
  printf '{"head_sha":"%s","head_branch":"%s","conclusion":"%s","path":"%s"}\n' \
    "${FAKE_SHA}" "${FAKE_BRANCH:-develop}" "${FAKE_CONCLUSION:-success}" "${FAKE_PATH:-.github/workflows/release.yml}" ;;
run)
  shift; [ "$1" = download ] || exit 9
  while [ $# -gt 0 ]; do case "$1" in -D) d=$2; shift 2 ;; *) shift ;; esac; done
  mkdir -p "$d"; cp -R "$FAKE_ARTS"/. "$d"/ ;;
attestation)
  [ "$2" = verify ] || exit 9
  f=$3
  digest=""; ref=""
  shift 3
  while [ $# -gt 0 ]; do case "$1" in --source-digest) digest=$2; shift 2 ;; --source-ref) ref=$2; shift 2 ;; *) shift ;; esac; done
  case " ${FAKE_UNATTESTED:-} " in *" $(basename "$f") "*) echo "no attestation" >&2; exit 1 ;; esac
  [ "$digest" = "$FAKE_ATTESTED_COMMIT" ] && [ "$ref" = refs/heads/develop ] || { echo "wrong source" >&2; exit 1; }
  s=$(sha "$f"); [ "${FAKE_WRONG_SUBJECT:-}" = "$(basename "$f")" ] && s=0000
  # The certificate as gh prints it; FAKE_CERT_* bend one field (gh itself
  # passed: its --signer-workflow is only a regex prefix).
  printf '[{"verificationResult":{"signature":{"certificate":{"sourceRepositoryRef":"%s","sourceRepositoryURI":"%s","buildSignerURI":"%s","sourceRepositoryDigest":"%s","runnerEnvironment":"%s"}},"statement":{"subject":[{"name":"%s","digest":{"sha256":"%s"}}]}}}]\n' \
    "${FAKE_CERT_REF:-$ref}" "${FAKE_CERT_REPO:-https://github.com/pqvolt/pqvolt}" \
    "${FAKE_CERT_WF:-https://github.com/pqvolt/pqvolt/.github/workflows/release.yml@refs/heads/develop}" \
    "${FAKE_CERT_DIGEST:-$digest}" "${FAKE_CERT_RUNNER:-github-hosted}" "$(basename "$f")" "$s" ;;
*) exit 9 ;;
esac
G
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" ATTEST_REPO=pqvolt/pqvolt FAKE_SHA=$commit FAKE_ATTESTED_COMMIT=$commit

arts() { # DIR NAMES...: one artifact folder per name
  local d=$1; shift
  rm -rf "$d"; mkdir -p "$d"
  local n
  for n in "$@"; do mkdir -p "$d/$n"; printf 'bytes of %s' "$n" >"$d/$n/$n"; done
}
good=(pqvolt-linux-amd64 pqvolt-windows-arm64.exe pqvolt-linux-arm64-tpm-static pqvolt-se-darwin-arm64 wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-linux-amd64-debug.so)
run_case() { # DESC WANT(0|1) [env...]
  local desc=$1 want=$2; shift 2
  rm -rf "$tmp/out"
  local rc=0
  env "$@" "$BASH" "$script" 42 "$tmp/out" "$commit" >"$tmp/log" 2>&1 || rc=$?
  if [ "$want" = 0 ] && [ "$rc" = 0 ]; then ok "$desc"
  elif [ "$want" = 1 ] && [ "$rc" != 0 ]; then ok "$desc"
  else bad "$desc (exit $rc)"; cat "$tmp/log"; fi
}
arts "$tmp/arts" "${good[@]}"
export FAKE_ARTS="$tmp/arts"
run_case "verified develop build is fetched" 0
if [ -f "$tmp/out/pqvolt-linux-amd64/pqvolt-linux-amd64" ] && [ ! -e "$tmp/out/wolfpkcs11-tpm-linux-amd64-debug.so" ]; then
  ok "layout DIR/<name>/<name>, debug module dropped"
else bad "layout"; fi
if [ -f "$tmp/out/pqvolt-se-darwin-arm64/pqvolt-se-darwin-arm64" ]; then ok "the Secure Enclave helper is promoted"; else bad "helper not promoted"; fi
run_case "an unattested Secure Enclave helper is refused" 1 FAKE_UNATTESTED=pqvolt-se-darwin-arm64
run_case "run on another commit is refused" 1 FAKE_SHA=0123456789012345678901234567890123456789
run_case "run on another branch is refused" 1 FAKE_BRANCH=feature
run_case "failed run is refused" 1 FAKE_CONCLUSION=failure
run_case "run of another workflow is refused" 1 FAKE_PATH=.github/workflows/ci.yml
run_case "attestation for another commit is refused" 1 FAKE_ATTESTED_COMMIT=0123456789012345678901234567890123456789
run_case "an unattested file is refused" 1 FAKE_UNATTESTED=pqvolt-windows-arm64.exe
run_case "a sha256 that is not the subject is refused" 1 FAKE_WRONG_SUBJECT=pqvolt-linux-amd64
# L2 (rc1 review): the exact-match check on gh's JSON.
run_case "another workflow file (release.yml2.yml) is refused" 1 FAKE_CERT_WF=https://github.com/pqvolt/pqvolt/.github/workflows/release.yml2.yml@refs/heads/develop
run_case "a workflow of another ref in the JSON is refused" 1 FAKE_CERT_WF=https://github.com/pqvolt/pqvolt/.github/workflows/release.yml@refs/heads/main
run_case "another source ref in the JSON is refused" 1 FAKE_CERT_REF=refs/heads/main
run_case "another repo in the JSON is refused" 1 FAKE_CERT_REPO=https://github.com/evil/pqvolt
run_case "another commit in the JSON is refused" 1 FAKE_CERT_DIGEST=0123456789012345678901234567890123456789
run_case "a self-hosted runner in the JSON is refused" 1 FAKE_CERT_RUNNER=self-hosted
arts "$tmp/arts2" pqvolt-linux-amd64 pqvolt-android-unsigned.apk
run_case "an app file in a develop run is refused" 1 FAKE_ARTS="$tmp/arts2"
arts "$tmp/arts4" pqvolt-linux-amd64 pqvolt-se-linux-amd64
run_case "a helper for another platform is refused" 1 FAKE_ARTS="$tmp/arts4"
arts "$tmp/arts3"
run_case "an empty run is refused" 1 FAKE_ARTS="$tmp/arts3"
rc=0; "$BASH" "$script" 42 "$tmp/out" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then ok "usage error exits 2"; else bad "usage exit $rc"; fi
rc=0; "$BASH" "$script" 42 "$tmp/out" abc >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then ok "a short commit is refused"; else bad "short commit exit $rc"; fi

echo "promote-fetch tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
