#!/usr/bin/env bash
# Fixture test for .github/scripts/signed-apk.sh (release.yml attest-signed-apk):
# zip "APKs", a fake apksigner and a fake gh (no network, no Android SDK).
# Also checks that the copied signer functions are identical to
# deploy/signer/bin/signer.sh and that release.yml pins the signer's
# certificate. Run: .github/scripts/test-signed-apk.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
script="$here/signed-apk.sh"
signer="$root/deploy/signer/bin/signer.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
# expect NAME ok|fail CMD...: CMD must succeed (ok) or fail with exit 1 (fail).
expect() {
  local name=$1 want=$2 rc=0; shift 2
  "$@" >"$tmp/out" 2>&1 || rc=$?
  if { [ "$want" = ok ] && [ "$rc" -eq 0 ]; } || { [ "$want" = fail ] && [ "$rc" -eq 1 ]; }; then
    ok "$name"
  else
    bad "$name (exit $rc, want $want)"; sed 's/^/    | /' "$tmp/out"
  fi
}
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

# --- the copies must stay identical to the signer's ---------------------------
fn_body() { # file name
  awk -v n="$2" '$0 ~ "^"n"\\(\\) \\{" {p = 1} p {print} p && /^}/ {exit}' "$1"
}
for fn in cert_of apk_content same_content; do
  a=$(fn_body "$signer" "$fn") b=$(fn_body "$script" "$fn")
  if [ -n "$a" ] && [ "$a" = "$b" ]; then ok "$fn is identical to the signer's"; else bad "$fn differs from deploy/signer/bin/signer.sh"; fi
done
conf_cert=$(sed -n 's/^EXPECTED_CERT=//p' "$root/deploy/signer/signer.conf")
wf_cert=$(sed -n 's/^ *EXPECTED_CERT: *"\{0,1\}\([0-9a-f]*\)"\{0,1\}$/\1/p' "$root/.github/workflows/release.yml")
if [[ $conf_cert =~ ^[0-9a-f]{64}$ ]] && [ "$wf_cert" = "$conf_cert" ]; then
  ok "release.yml pins the signer's certificate"
else
  bad "release.yml EXPECTED_CERT ($wf_cert) != signer.conf ($conf_cert)"
fi

# --- fixtures -----------------------------------------------------------------
CERT=c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a
mkapk() { # out [extra entries as name=content ...]
  local out=$1 d; shift
  d=$(mktemp -d "$tmp/apk.XXXXXX")
  mkdir -p "$d/res" "$d/lib/arm64-v8a"
  echo manifest >"$d/AndroidManifest.xml"; echo dex >"$d/classes.dex"
  echo icon >"$d/res/icon.png"; echo so >"$d/lib/arm64-v8a/libgojni.so"
  for kv in "$@"; do mkdir -p "$d/$(dirname "${kv%%=*}")"; printf '%s\n' "${kv#*=}" >"$d/${kv%%=*}"; done
  (cd "$d" && zip -qrXD "$out" .)
}
mkapk "$tmp/unsigned.apk"
mkapk "$tmp/signed.apk" META-INF/CERT.SF=sf META-INF/CERT.RSA=rsa META-INF/MANIFEST.MF=mf
mkapk "$tmp/signed-other.apk" META-INF/CERT.RSA=rsa classes2.dex=injected
mkapk "$tmp/signed-changed.apk" META-INF/CERT.RSA=rsa res/icon.png=changed

# Fake apksigner: prints $FAKE_CERTS (one "Signer #N certificate SHA-256 digest"
# line per word), or fails when FAKE_CERTS=FAIL.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/apksigner" <<'EOF'
#!/usr/bin/env bash
[ "$1 $2" = "verify --print-certs" ] || { echo "fake apksigner: bad args $*" >&2; exit 2; }
[ "${FAKE_CERTS:-}" != FAIL ] || { echo "DOES NOT VERIFY" >&2; exit 1; }
i=0; for c in $FAKE_CERTS; do i=$((i + 1)); echo "Signer #$i certificate DN: CN=test"; echo "Signer #$i certificate SHA-256 digest: $c"; done
EOF
chmod +x "$tmp/bin/apksigner"
export APKSIGNER="$tmp/bin/apksigner" EXPECTED_CERT=$CERT

# case_dir NAME SIGNED_APK: a download dir with the two APKs and SHA256SUMS =
# the attested one (unsigned + other files) plus the signed APK's line.
orig="$tmp/SHA256SUMS.orig"
{
  printf '%s  %s\n' 1111111111111111111111111111111111111111111111111111111111111111 install.sh
  printf '%s  %s\n' "$(sha "$tmp/unsigned.apk")" pqvolt-android-unsigned.apk
  printf '%s  %s\n' 2222222222222222222222222222222222222222222222222222222222222222 pqvolt-linux-amd64
} >"$orig"
export ATTESTED_SUMS; ATTESTED_SUMS=$(sha "$orig")
case_dir() {
  local d="$tmp/case-$1"
  mkdir -p "$d"
  cp "$tmp/unsigned.apk" "$d/pqvolt-android-unsigned.apk"
  cp "$2" "$d/pqvolt-android.apk"
  cp "$orig" "$d/SHA256SUMS"
  printf '%s  %s\n' "$(sha "$2")" pqvolt-android.apk >>"$d/SHA256SUMS"
  echo "$d"
}

d=$(case_dir ok "$tmp/signed.apk")
FAKE_CERTS=$CERT expect "check: signed from the attested APK, our cert" ok "$script" check "$d"
FAKE_CERTS=$CERT expect "check: wrong ATTESTED_SUMS" fail env ATTESTED_SUMS=00 "$script" check "$d"
FAKE_CERTS=0000000000000000000000000000000000000000000000000000000000000000 expect "check: other certificate" fail "$script" check "$d"
FAKE_CERTS="$CERT $CERT" expect "check: two signers" fail "$script" check "$d"
FAKE_CERTS=FAIL expect "check: apksigner verify fails" fail "$script" check "$d"

d=$(case_dir other "$tmp/signed-other.apk")
FAKE_CERTS=$CERT expect "check: signed APK has an extra entry" fail "$script" check "$d"
d=$(case_dir changed "$tmp/signed-changed.apk")
FAKE_CERTS=$CERT expect "check: signed APK has a changed entry" fail "$script" check "$d"

d=$(case_dir noline "$tmp/signed.apk")
cp "$orig" "$d/SHA256SUMS"
FAKE_CERTS=$CERT expect "check: SHA256SUMS lacks the signed APK" fail "$script" check "$d"

d=$(case_dir wrongline "$tmp/signed.apk")
{ cat "$orig"; printf '%s  %s\n' "$(sha "$tmp/signed-other.apk")" pqvolt-android.apk; } >"$d/SHA256SUMS"
FAKE_CERTS=$CERT expect "check: SHA256SUMS lists another signed APK" fail "$script" check "$d"

d=$(case_dir otherchange "$tmp/signed.apk")
sed 's/^2222/3333/' "$d/SHA256SUMS" >"$d/s" && mv "$d/s" "$d/SHA256SUMS"
FAKE_CERTS=$CERT expect "check: another SHA256SUMS line changed" fail "$script" check "$d"

d=$(case_dir unsignedswap "$tmp/signed.apk")
cp "$tmp/signed-other.apk" "$d/pqvolt-android-unsigned.apk"
FAKE_CERTS=$CERT expect "check: unsigned APK is not the listed one" fail "$script" check "$d"

d=$(case_dir missing "$tmp/signed.apk")
rm "$d/pqvolt-android.apk"
FAKE_CERTS=$CERT expect "check: signed APK missing" fail "$script" check "$d"

# --- fake gh: releases in $FAKE_GH/<tag>/, attestation mode in $FAKE_GH/mode ---
FAKE_GH="$tmp/gh"; export FAKE_GH
mkdir -p "$FAKE_GH"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
D=$FAKE_GH
echo "$*" >>"$D/calls.log"
case "$1 $2" in
  "release view")
    t=$3; [ -d "$D/$t" ] || exit 1
    (cd "$D/$t" && for f in *; do [ -e "$f" ] && echo "$f"; done) ;;
  "release download")
    t=$3; shift 3; pat="" dir=.
    while [ $# -gt 0 ]; do case $1 in -p) pat=$2; shift 2;; -D) dir=$2; shift 2;; *) shift;; esac; done
    [ -f "$D/$t/$pat" ] || { echo "no assets match" >&2; exit 1; }
    cp "$D/$t/$pat" "$dir/" ;;
  "attestation verify")
    f=$3; shift 3; ref="" repo="" wf="" deny=no
    while [ $# -gt 0 ]; do case $1 in --source-ref) ref=$2; shift 2;; --repo) repo=$2; shift 2;; --signer-workflow) wf=$2; shift 2;; --deny-self-hosted-runners) deny=yes; shift;; *) shift;; esac; done
    [ "$deny" = yes ] || { echo "fake gh: --deny-self-hosted-runners missing" >&2; exit 3; }
    mode=$(cat "$D/mode" 2>/dev/null || echo ok)
    runner=github-hosted
    case $mode in
      fail) echo "no matching attestations" >&2; exit 1 ;;
      wrongref) ref=refs/heads/main ;;
      selfhosted) runner=self-hosted ;;
    esac
    if command -v sha256sum >/dev/null; then s=$(sha256sum "$f" | cut -d' ' -f1); else s=$(shasum -a 256 "$f" | cut -d' ' -f1); fi
    jq -n --arg ref "$ref" --arg repo "https://github.com/$repo" --arg wf "https://github.com/${wf}@$ref" --arg sha "$s" --arg r "$runner" '
      [{verificationResult: {signature: {certificate: {sourceRepositoryRef: $ref, sourceRepositoryURI: $repo,
        buildSignerURI: $wf, runnerEnvironment: $r}},
        statement: {subject: [{name: "x", digest: {sha256: $sha}}]}}}]' ;;
  *) echo "fake gh: unsupported: $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" REPO=test-org/test-repo GH_TOKEN=x

d=$(case_dir verify "$tmp/signed.apk")
expect "verify-unsigned: attested" ok "$script" verify-unsigned v1.0.25.3-rc1 "$d"
echo fail >"$FAKE_GH/mode"
expect "verify-unsigned: no attestation" fail "$script" verify-unsigned v1.0.25.3-rc1 "$d"
echo wrongref >"$FAKE_GH/mode"
expect "verify-unsigned: attestation for another ref" fail "$script" verify-unsigned v1.0.25.3-rc1 "$d"
echo selfhosted >"$FAKE_GH/mode"
expect "verify-unsigned: built on a self-hosted runner" fail "$script" verify-unsigned v1.0.25.3-rc1 "$d"
rm -f "$FAKE_GH/mode"
expect "verify-unsigned: bad tag" fail "$script" verify-unsigned 'v1;rm' "$d"

# wait: a release with everything; one whose SHA256SUMS lacks the signed APK.
mkdir -p "$FAKE_GH/v1.0.0-rc1" "$FAKE_GH/v1.0.0-rc2"
cp "$(case_dir w1 "$tmp/signed.apk")"/* "$FAKE_GH/v1.0.0-rc1/"
cp "$tmp/unsigned.apk" "$FAKE_GH/v1.0.0-rc2/pqvolt-android-unsigned.apk"
cp "$tmp/signed.apk" "$FAKE_GH/v1.0.0-rc2/pqvolt-android.apk"
cp "$orig" "$FAKE_GH/v1.0.0-rc2/SHA256SUMS"
expect "wait: signed APK and its SHA256SUMS line present" ok env WAIT_SECONDS=0 "$script" wait v1.0.0-rc1 "$tmp/dl1"
FAKE_CERTS=$CERT expect "wait + check on the downloaded files" ok "$script" check "$tmp/dl1"
expect "wait: SHA256SUMS without the signed APK times out" fail env WAIT_SECONDS=0 "$script" wait v1.0.0-rc2 "$tmp/dl2"
expect "wait: release without assets times out" fail env WAIT_SECONDS=0 "$script" wait v9.9.9 "$tmp/dl3"
expect "wait: polls until the line appears" ok env WAIT_SECONDS=5 WAIT_INTERVAL=1 bash -c '
  ( sleep 2; printf "%s  pqvolt-android.apk\n" "$1" >>"$FAKE_GH/v1.0.0-rc2/SHA256SUMS" ) &
  "$0" wait v1.0.0-rc2 "$2"; rc=$?; wait; exit $rc' "$script" "$(sha "$tmp/signed.apk")" "$tmp/dl4"

rc=0; "$script" check >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 2 ]; then ok "usage error exits 2"; else bad "usage error exit $rc"; fi

echo "signed-apk tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
