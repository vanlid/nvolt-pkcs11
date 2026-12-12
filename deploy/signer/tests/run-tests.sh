#!/usr/bin/env bash
# Signer tests: run INSIDE the signer image (deploy/signer/test.sh does that).
# Real apksigner/zipalign/keytool/jq/flock, a throwaway keystore generated here,
# and PATH shims for gh, curl (a tiny ntfy: publish + JSON stream) and pqvolt
# (tests/mocks). No network, no real releases, no real vault, no real ntfy.
# The release.yml trigger step is extracted from the workflow (mounted at
# $RELEASE_WORKFLOW by test.sh) and run against the same mock ntfy.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SIGNER=/opt/signer/bin/signer.sh
ROOT=$(mktemp -d "${WORK_DIR:-/work}/signer-tests.XXXXXX")
LP=""
trap 'if [ -n "$LP" ]; then kill "$LP" 2>/dev/null || true; fi; rm -rf "$ROOT"' EXIT
export PATH="$HERE/mocks:$PATH"
RELEASE_WORKFLOW=${RELEASE_WORKFLOW:-/opt/signer/release.yml}

TOKEN=ghp_TESTTOKEN_must_never_appear_in_logs_123
TOPIC=secret-topic-must-not-appear-77
TRIGGER=trigger-topic-must-not-appear-42
AUTH=tk_ntfyauth_must_not_appear_5
UNSIGNED=pqvolt-android-unsigned.apk
SIGNED=pqvolt-android.apk
COMMIT=5b1e9b1c0ffee0000000000000000000000000aa   # the fixtures' commit (= mocks/gh MOCK_COMMIT)
REAL_CERT=c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a

pass=0 fail=0
ok()   { pass=$((pass + 1)); echo "  ok   $*"; }
bad()  {
  fail=$((fail + 1)); echo "  FAIL $*"
  # listener tests: show the listener log once per test
  if [ -s "${T:-}/listen.log" ] && [ ! -e "$T/.dumped" ]; then
    touch "$T/.dumped"; sed 's/^/    | /' "$T/listen.log" | tail -n 60
  fi
}
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

# --- throwaway keystore (once) -------------------------------------------------
KS=$ROOT/test.p12
keytool -genkeypair -keystore "$KS" -storetype PKCS12 -alias nvolt -keyalg RSA -keysize 2048 \
  -dname "CN=pqvolt signer test" -validity 2 -storepass testpass -keypass testpass >/dev/null 2>&1
TEST_CERT=$(keytool -list -v -keystore "$KS" -storepass testpass 2>/dev/null |
  awk '/SHA256:/{print $2; exit}' | tr -d ':' | tr 'A-F' 'a-f')
[[ $TEST_CERT =~ ^[0-9a-f]{64}$ ]] || { echo "could not read test cert digest"; exit 1; }
echo "test keystore cert sha256 $TEST_CERT"

# A pre-signed copy for the "already signed" cases (same tool path as the signer).
PRESIGNED=$ROOT/presigned.apk
(
  export ANDROID_KEYSTORE_B64 ANDROID_KEYSTORE_PASSWORD=testpass WORK_DIR=$ROOT
  ANDROID_KEYSTORE_B64=$(base64 -w0 "$KS")
  /opt/signer/bin/sign-apk.sh "$HERE/fixtures/fake-unsigned.apk" "$PRESIGNED" >/dev/null
)
# An older release's APK, signed with the same key: never accepted for a new tag.
PRESIGNED_OLD=$ROOT/presigned-old.apk
(
  export ANDROID_KEYSTORE_B64 ANDROID_KEYSTORE_PASSWORD=testpass WORK_DIR=$ROOT
  ANDROID_KEYSTORE_B64=$(base64 -w0 "$KS")
  /opt/signer/bin/sign-apk.sh "$HERE/fixtures/fake-unsigned-old.apk" "$PRESIGNED_OLD" >/dev/null
)

# --- per-test environment ------------------------------------------------------
reset() {
  T=$(mktemp -d "$ROOT/t.XXXXXX")
  export STATE_DIR=$T/state WORK_DIR=$T/work MOCK_GH_DIR=$T/gh MOCK_VAULT=$T/vault \
         MOCK_CURL_LOG=$T/ntfy.log SIGNER_CONF=$T/signer.conf NVOLT_CONFIG=$T/nvolt \
         MOCK_NTFY_DIR=$T/ntfyd MOCK_CURL_ARGV=$T/curl-argv.log
  mkdir -p "$STATE_DIR" "$WORK_DIR" "$MOCK_GH_DIR/releases" "$MOCK_VAULT" "$MOCK_NTFY_DIR"
  : >"$MOCK_CURL_LOG"; : >"$MOCK_GH_DIR/calls.log"; : >"$MOCK_GH_DIR/uploads.log"; : >"$MOCK_VAULT/calls.log"
  : >"$MOCK_NTFY_DIR/connects.log"; : >"$MOCK_CURL_ARGV"; : >"$T/listen.log"
  sed -e 's|^REPO=.*|REPO=test-org/test-repo|' \
      -e "s|^EXPECTED_CERT=.*|EXPECTED_CERT=$TEST_CERT|" \
      -e 's|^NTFY_SERVER=.*|NTFY_SERVER=https://ntfy.test|' \
      /etc/signer/signer.conf >"$SIGNER_CONF"
  RKEY=$T/release-key/release.key; export MOCK_RELEASE_KEY_FILE=$RKEY
  DKEY=$T/dev-key/dev.key; export MOCK_DEV_KEY_FILE=$DKEY
  printf 'GH_TOKEN=%s\nNTFY_TOPIC=%s\nPQVOLT_SIGNER_TOPIC=%s\n' "$TOKEN" "$TOPIC" "$TRIGGER" >"$MOCK_VAULT/pqvolt-signer.env"
  printf 'ANDROID_KEYSTORE_B64=%s\nANDROID_KEYSTORE_PASSWORD=testpass\n' "$(base64 -w0 "$KS")" \
    >"$MOCK_VAULT/nvolt-android-signing.env"
}

# mk_release <tag> [prerelease=false] [draft=false]: unsigned APK + SHA256SUMS
mk_release() {
  local r="$MOCK_GH_DIR/releases/$1"
  mkdir -p "$r/assets"
  jq -n --argjson p "${2:-false}" --argjson d "${3:-false}" '{prerelease:$p, draft:$d}' >"$r/meta.json"
  cp "$HERE/fixtures/fake-unsigned.apk" "$r/assets/$UNSIGNED"
  printf 'cli-binary-content\n' >"$r/assets/pqvolt-linux-amd64"
  (cd "$r/assets" && sha256sum pqvolt-linux-amd64 "$UNSIGNED" >SHA256SUMS)
}
assets() { echo "$MOCK_GH_DIR/releases/$1/assets"; }
run_once() { local rc=0; "$SIGNER" --once >>"$T/out.log" 2>&1 || rc=$?; return $rc; }
ntfy_count() { grep -c -- "$1" "$MOCK_CURL_LOG" || true; }
uploads() { wc -l <"$MOCK_GH_DIR/uploads.log"; }
cert_of() { apksigner verify --print-certs "$1" | awk '/Signer #1 certificate SHA-256 digest/{print $NF}'; }
no_secrets_in_log() { ! grep -qF -e "$TOKEN" -e "$TOPIC" -e "$TRIGGER" -e "$AUTH" -e testpass "$T/out.log" "$T/listen.log"; }
no_leftovers() { [ -z "$(find "$WORK_DIR" -mindepth 1 -print -quit)" ] && [ -z "$(find "$ROOT" -path "$ROOT/t.*" -name '*.p12' -print -quit)" ]; }

# --- tests ---------------------------------------------------------------------
echo "1. happy path (prerelease rc tag)"
reset; mk_release v1.0.25.2-rc1 true
orig_sums=$(cat "$(assets v1.0.25.2-rc1)/SHA256SUMS")
run_once || bad "signer exited non-zero"
a=$(assets v1.0.25.2-rc1)
check "signed APK uploaded" test -f "$a/$SIGNED"
check "signed with the expected (test) cert" test "$(cert_of "$a/$SIGNED")" = "$TEST_CERT"
v=$(apksigner verify -v "$a/$SIGNED")
check "v2 only, like the Gradle build" bash -c 'grep -q "v1 scheme (JAR signing): false" <<<"$0" && grep -q "v2 scheme (APK Signature Scheme v2): true" <<<"$0" && grep -q "v3 scheme (APK Signature Scheme v3): false" <<<"$0"' "$v"
check "16 KB page aligned" zipalign -c -P 16 4 "$a/$SIGNED"
sha=$(sha256sum "$a/$SIGNED" | cut -d' ' -f1)
check "SHA256SUMS has the signed line" grep -qx "$sha  $SIGNED" "$a/SHA256SUMS"
check "SHA256SUMS other lines untouched" test "$(grep -vx "$sha  $SIGNED" "$a/SHA256SUMS")" = "$orig_sums"
check "only the two allowed assets uploaded" test "$(cut -d' ' -f3 "$MOCK_GH_DIR/uploads.log" | LC_ALL=C sort -u | tr '\n' ' ')" = "SHA256SUMS $SIGNED "
check "ntfy 'signed' sent to server/topic" grep -q "^https://ntfy.test/$TOPIC	pqvolt v1.0.25.2-rc1 signed	default	.*$sha" "$MOCK_CURL_LOG"
check "attestation verified with repo, workflow, tag ref" grep -q -- "attestation verify .*--repo test-org/test-repo --signer-workflow test-org/test-repo/.github/workflows/release.yml --source-ref refs/tags/v1.0.25.2-rc1 --deny-self-hosted-runners" "$MOCK_GH_DIR/calls.log"
check "keystore only in the signing pqvolt run" grep -q -- "run -q -p nvolt-android-signing -- /opt/signer/bin/sign-apk.sh" "$MOCK_VAULT/calls.log"
check "token/topic/password never in logs" no_secrets_in_log
check "tmp keystore and work dirs removed" no_leftovers
cat "$T/out.log"
check "heartbeat written" test -s "$STATE_DIR/heartbeat"
check "healthcheck healthy" /opt/signer/bin/healthcheck.sh

echo "2. idempotency"
u=$(uploads); n=$(wc -l <"$MOCK_CURL_LOG")
run_once || bad "second run exited non-zero"
check "second run: no uploads" test "$(uploads)" = "$u"
check "second run: no notifications" test "$(wc -l <"$MOCK_CURL_LOG")" = "$n"
check "second run: release not even opened" bash -c '! tail -n 2 "$0" | grep -q "releases/tags"' "$MOCK_GH_DIR/calls.log"
rm -f "$STATE_DIR/done/v1.0.25.2-rc1"   # e.g. a fresh volume
run_once || bad "run without done marker exited non-zero"
check "fresh state: re-checked, nothing uploaded" test "$(uploads)" = "$u"
check "fresh state: no notification" test "$(wc -l <"$MOCK_CURL_LOG")" = "$n"
check "fresh state: marked done again" test -e "$STATE_DIR/done/v1.0.25.2-rc1"

echo "3. already-signed release skipped; missing SHA256SUMS line repaired"
reset; mk_release v1.0.24
a=$(assets v1.0.24); cp "$PRESIGNED" "$a/$SIGNED"
(cd "$a" && sha256sum "$SIGNED" >>SHA256SUMS)
mk_release v1.0.23
b=$(assets v1.0.23); cp "$PRESIGNED" "$b/$SIGNED"
run_once || bad "signer exited non-zero"
check "no signing for signed releases" bash -c '! grep -q nvolt-android-signing "$0"' "$MOCK_VAULT/calls.log"
check "unsigned APK of signed releases still attested" bash -c 'grep -q "attestation verify .*refs/tags/v1.0.24" "$0" && grep -q "attestation verify .*refs/tags/v1.0.23" "$0"' "$MOCK_GH_DIR/calls.log"
check "done markers hold the signed sha256" test "$(cat "$STATE_DIR/done/v1.0.23")" = "$(sha256sum "$PRESIGNED" | cut -d' ' -f1)"
check "complete release: nothing uploaded" bash -c '! grep -q "UPLOAD v1.0.24" "$0"' "$MOCK_GH_DIR/uploads.log"
check "SHA256SUMS line added where missing" grep -qx "$(sha256sum "$PRESIGNED" | cut -d' ' -f1)  $SIGNED" "$b/SHA256SUMS"
check "only SHA256SUMS uploaded for the repair" test "$(cat "$MOCK_GH_DIR/uploads.log")" = "UPLOAD v1.0.23 SHA256SUMS"

echo "3b. an APK signed with the right key but not made from the tag's APK is refused"
reset; mk_release v1.0.40
a=$(assets v1.0.40); cp "$PRESIGNED_OLD" "$a/$SIGNED"
sums_before=$(cat "$a/SHA256SUMS")
run_once || bad "signer exited non-zero"
check "refusal alert sent" test "$(ntfy_count 'REFUSED v1.0.40')" = 1
check "alert says it is not the tag's APK" grep -q "not made from the tag's attested" "$MOCK_CURL_LOG"
check "SHA256SUMS not blessed, nothing uploaded" bash -c 'test "$(cat "$0")" = "$1" && test "$(wc -l <"$2")" = 0' "$a/SHA256SUMS" "$sums_before" "$MOCK_GH_DIR/uploads.log"
check "not marked done" test ! -e "$STATE_DIR/done/v1.0.40"

echo "3c. done releases are re-checked for SHA256SUMS drift"
reset; mk_release v1.0.41
run_once || bad "signer exited non-zero"
a=$(assets v1.0.41)
sha=$(sha256sum "$a/$SIGNED" | cut -d' ' -f1)
check "marked done with the signed sha256" test "$(cat "$STATE_DIR/done/v1.0.41")" = "$sha"
sed -i "s|^$sha  $SIGNED\$|2222222222222222222222222222222222222222222222222222222222222222  $SIGNED|" "$a/SHA256SUMS"
run_once || true
check "drift found and refused" test "$(ntfy_count 'REFUSED v1.0.41')" = 1
check "drift logged" grep -q "no longer lists the signed sha256" "$T/out.log"
check "not marked done while drifted" test ! -e "$STATE_DIR/done/v1.0.41"
# A marker from an older signer (empty) is re-checked once and then holds the sha.
reset; mk_release v1.0.42
run_once || bad "signer exited non-zero"
: >"$STATE_DIR/done/v1.0.42"; u=$(uploads)
run_once || bad "re-check exited non-zero"
check "empty marker: re-checked without uploads" test "$(uploads)" = "$u"
check "empty marker: now holds the sha256" test "$(cat "$STATE_DIR/done/v1.0.42")" = "$(sha256sum "$(assets v1.0.42)/$SIGNED" | cut -d' ' -f1)"

echo "3d. release.json: rebuilt with the signed APK, signed with the release key"
# mk_json <tag> <base>: release.yml's release-unsigned.json for the release's
# current assets (SHA256SUMS order, sizes).
mk_json() {
  local a; a=$(assets "$1")
  {
    printf '{"schema": 2, "release": "%s", "channel": "%s", "base": "%s", "build": 77, "commit": "%s", "assets": [' \
      "$1" "$(case $1 in dev) echo dev ;; *-rc*) echo rc ;; *) echo stable ;; esac)" "$2" "$COMMIT"
    local first=1 sum name
    while read -r sum name; do
      [ -n "$first" ] || printf ','
      first=""
      printf '{"name": "%s", %s, "sha256": "%s", "size": %s}' "$name" "$(kind_of "$name")" "$sum" "$(wc -c <"$a/$name")"
    done < <(LC_ALL=C sort -k2 "$a/SHA256SUMS")
    printf ']}\n'
  } >"$a/release-unsigned.json"
}
# kind_of <name>: release-json.sh's kind/platform/variant for the fixture names
# (pqvolt checks them against the name: L1 of the rc1 review).
kind_of() {
  case $1 in
    pqvolt-linux-amd64) echo '"kind": "cli", "platform": "linux-amd64", "variant": "plain"' ;;
    wolfpkcs11-tpm-linux-amd64.so) echo '"kind": "module", "platform": "linux-amd64", "variant": "tpm"' ;;
    pqvolt-se-darwin-arm64) echo '"kind": "helper", "platform": "darwin-arm64", "variant": "se"' ;;
    pqvolt-android-unsigned.apk) echo '"kind": "app", "platform": "android", "variant": "unsigned"' ;;
    *) echo '"kind": "file"' ;;
  esac
}
reset; mkdir -p "$(dirname "$RKEY")"
pqvolt release-key generate --out "$RKEY" >"$T/keygen.log"
KEYSEED=$(sed -n 2p "$RKEY")
mk_release v1.0.25.2-rc2 true; mk_json v1.0.25.2-rc2 1.0.25.2
run_once || bad "signer exited non-zero"
a=$(assets v1.0.25.2-rc2)
check "release.json and release.json.sig uploaded" test -s "$a/release.json" -a -s "$a/release.json.sig"
check "release.json.sig verifies with the release key" pqvolt release-key verify --key "$RKEY" "$a/release.json"
check "release.json.sig uploaded before release.json" test "$(grep -E 'UPLOAD v1.0.25.2-rc2 release\.json' "$MOCK_GH_DIR/uploads.log" | cut -d' ' -f3 | tr '\n' ' ')" = "release.json.sig release.json "
sha=$(sha256sum "$a/$SIGNED" | cut -d' ' -f1)
check "release.json lists the signed APK (sha256, size)" jq -e --arg s "$sha" --argjson z "$(wc -c <"$a/$SIGNED")" \
  'any(.assets[]; .name == "pqvolt-android.apk" and .sha256 == $s and .size == $z and .kind == "app" and .variant == "signed")' "$a/release.json"
check "release.json keeps release-unsigned.json's assets" test "$(jq '.assets | length' "$a/release.json")" = 3
check "release-unsigned.json attested for the tag at its commit" grep -q -- "attestation verify .*release-unsigned.json .*--source-ref refs/tags/v1.0.25.2-rc2 --source-digest $COMMIT --deny-self-hosted-runners" "$MOCK_GH_DIR/calls.log"
check "its commit checked to be on develop" grep -qx -- "api repos/test-org/test-repo/compare/develop...$COMMIT" "$MOCK_GH_DIR/calls.log"
check "the CLI binary verified as the develop build of the commit" grep -q -- "attestation verify .*/pqvolt-linux-amd64 --repo test-org/test-repo --signer-workflow test-org/test-repo/.github/workflows/release.yml --source-ref refs/heads/develop --source-digest $COMMIT --deny-self-hosted-runners" "$MOCK_GH_DIR/calls.log"
check "release-key sign told the expected release" grep -q -- "release-key sign --key .* --release v1.0.25.2-rc2 --from " "$MOCK_VAULT/calls.log"
check "SHA256SUMS does not list release.json*" bash -c '! grep -q "release.json" "$0"' "$a/SHA256SUMS"
check "ntfy 'release.json signed'" grep -q "pqvolt v1.0.25.2-rc2 release.json signed" "$MOCK_CURL_LOG"
check "the release key never in logs" bash -c '! grep -qF "$0" "$1" "$2"' "$KEYSEED" "$T/out.log" "$MOCK_CURL_LOG"
u=$(uploads)
run_once || bad "second run exited non-zero"
check "signed release: second run uploads nothing" test "$(uploads)" = "$u"
# A lost signature (pass died between uploads): the same bytes again, no alert.
rm "$a/release.json.sig"; cp "$a/release.json" "$T/rj.before"
run_once || bad "repair run exited non-zero"
check "lost signature re-made" pqvolt release-key verify --key "$RKEY" "$a/release.json"
check "release.json unchanged (deterministic)" cmp -s "$a/release.json" "$T/rj.before"
check "no 'replaced' alert for a missing file" test "$(ntfy_count 'release.json replaced')" = 0
# Only the signature got up (the pass died between the uploads): the next pass completes it.
rm "$a/release.json"
run_once || bad "completion run exited non-zero"
check "lost release.json (signature already up) re-made" cmp -s "$a/release.json" "$T/rj.before"
check "  ... and its signature still verifies" pqvolt release-key verify --key "$RKEY" "$a/release.json"
# A replaced release.json (signature kept) is caught once the release is opened again.
rm "$a/release.json.sig"; printf '{"evil":1}\n' >"$a/release.json"
run_once || true
check "replaced release.json restored" cmp -s "$a/release.json" "$T/rj.before"
check "replacement alerted" test "$(ntfy_count 'release.json replaced')" = 1

echo "3e. release.json without an APK; refusals"
reset; mkdir -p "$(dirname "$RKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null
# no_apk <tag>: a release without the APK (best-effort build failed)
no_apk() { rm "$(assets "$1")/$UNSIGNED"; (cd "$(assets "$1")" && sha256sum pqvolt-linux-amd64 >SHA256SUMS); }
mk_release v1.0.43; no_apk v1.0.43
mk_json v1.0.43 1.0.43
run_once || bad "signer exited non-zero"
a=$(assets v1.0.43)
check "no APK: release.json signed as release.yml made it" bash -c 'pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null && test "$(jq -c .assets "$1/release.json")" = "$(jq -c .assets "$1/release-unsigned.json")"' "$RKEY" "$a"
reset; mkdir -p "$(dirname "$RKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null
mk_release v1.0.44; no_apk v1.0.44; mk_json v1.0.44 1.0.44
echo fail >"$MOCK_GH_DIR/attest.mode"
run_once || true
check "unattested release-unsigned.json: refused, nothing signed" bash -c 'test ! -e "$0/release.json" && grep -q "REFUSED v1.0.44" "$1"' "$(assets v1.0.44)" "$MOCK_CURL_LOG"
reset; mkdir -p "$(dirname "$RKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null
mk_release v1.0.45; no_apk v1.0.45; mk_json v1.0.45 1.0.45
sed -i 's/"release": "v1.0.45"/"release": "v1.0.46"/' "$(assets v1.0.45)/release-unsigned.json"
run_once || true
check "release-unsigned.json of another release: refused" bash -c 'test ! -e "$0/release.json" && grep -q "REFUSED v1.0.45" "$1"' "$(assets v1.0.45)" "$MOCK_CURL_LOG"
reset   # no key generated
mk_release v1.0.47; no_apk v1.0.47; mk_json v1.0.47 1.0.47
run_once || true
check "missing release key: error alert, nothing signed" bash -c 'test ! -e "$0/release.json" && grep -q "release key unavailable" "$1"' "$(assets v1.0.47)" "$MOCK_CURL_LOG"

echo "3f. build once, promote: the signer itself checks commit, develop and every binary (rc1 review H1)"
# refused_json <tag> <what>: nothing signed, a refusal alert for <tag>
refused_json() {
  local a; a=$(assets "$1")
  test ! -e "$a/release.json" && test ! -e "$a/release.json.sig" && grep -q "REFUSED $1" "$MOCK_CURL_LOG" &&
    ! grep -q "release-key sign" "$MOCK_VAULT/calls.log"
}
# promo <tag>: a fresh release with release-unsigned.json and a release key
promo() { reset; mkdir -p "$(dirname "$RKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null; mk_release "$1"; no_apk "$1"; mk_json "$1" "${1#v}"; }
promo v1.0.70; echo diverged >"$MOCK_GH_DIR/compare.status"; run_once || true
check "commit not on develop (diverged): refused" refused_json v1.0.70
check "  ... the alert names develop" grep -q "not on develop" "$MOCK_CURL_LOG"
promo v1.0.71; echo ahead >"$MOCK_GH_DIR/compare.status"; run_once || true
check "commit ahead of develop: refused" refused_json v1.0.71
promo v1.0.72; echo identical >"$MOCK_GH_DIR/compare.status"; run_once || bad "signer exited non-zero"
check "commit = develop's head (identical): signed" pqvolt release-key verify --key "$RKEY" "$(assets v1.0.72)/release.json"
promo v1.0.73; echo 0123456789012345678901234567890123456789 >"$MOCK_GH_DIR/attest.commit"; run_once || true
check "release-unsigned.json attested at another commit than it names: refused" refused_json v1.0.73
promo v1.0.74; echo wrongdigest >"$MOCK_GH_DIR/attest.mode"; run_once || true
check "gh passes but its JSON names another commit: refused" refused_json v1.0.74
promo v1.0.75; echo wrongwf >"$MOCK_GH_DIR/attest.mode"; run_once || true
check "another workflow (release.yml2.yml): refused" refused_json v1.0.75
promo v1.0.76; echo refs/tags/v1.0.76 >"$MOCK_GH_DIR/attest.ref.pqvolt-linux-amd64"; run_once || true
check "CLI binary built by the tag run, not develop: refused" refused_json v1.0.76
check "  ... the alert names the binary and develop" grep -q "pqvolt-linux-amd64 .*refs/heads/develop" "$MOCK_CURL_LOG"
promo v1.0.77; touch "$MOCK_GH_DIR/attest.fail.pqvolt-linux-amd64"; run_once || true
check "unattested CLI binary: refused" refused_json v1.0.77
promo v1.0.78; printf 'swapped\n' >"$(assets v1.0.78)/pqvolt-linux-amd64"; run_once || true
check "published CLI binary differs from release-unsigned.json: refused" refused_json v1.0.78
promo v1.0.79; rm "$(assets v1.0.79)/pqvolt-linux-amd64"; run_once || true
check "listed CLI binary missing from the release: refused" refused_json v1.0.79
promo v1.0.80; sed -i 's/{"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain"/{"name": "pqvolt-linux-amd64", "kind": "file"/' "$(assets v1.0.80)/release-unsigned.json"
run_once || true
check "CLI binary listed as kind file (dodging the check): pqvolt refuses to sign" bash -c 'test ! -e "$0/release.json" && grep -q "REFUSED v1.0.80" "$1"' "$(assets v1.0.80)" "$MOCK_CURL_LOG"
promo v1.0.81; jq '.assets |= map(select(.kind != "cli"))' "$(assets v1.0.81)/release-unsigned.json" >"$T/x.json" && cp "$T/x.json" "$(assets v1.0.81)/release-unsigned.json"
run_once || true
check "no CLI binary listed at all: refused" refused_json v1.0.81
promo v1.0.82; sed -i "s/\"commit\": \"$COMMIT\"/\"commit\": \"5b1e9b1\"/" "$(assets v1.0.82)/release-unsigned.json"; run_once || true
check "short commit: refused" refused_json v1.0.82
# U16: the macOS Secure Enclave helper is a develop build too.
promo_se() {
  reset; mkdir -p "$(dirname "$RKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null
  mk_release "$1"; no_apk "$1"
  printf 'se-helper-content\n' >"$(assets "$1")/pqvolt-se-darwin-arm64"
  (cd "$(assets "$1")" && sha256sum pqvolt-linux-amd64 pqvolt-se-darwin-arm64 >SHA256SUMS)
  mk_json "$1" "${1#v}"
}
promo_se v1.0.83; run_once || bad "signer exited non-zero"
check "Secure Enclave helper of the develop build: signed" bash -c 'pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null && jq -e "any(.assets[]; .name == \"pqvolt-se-darwin-arm64\" and .kind == \"helper\")" "$1/release.json" >/dev/null' "$RKEY" "$(assets v1.0.83)"
check "  ... and its attestation was checked" grep -q "2 binaries/modules are the develop build" "$T/out.log"
promo_se v1.0.84; touch "$MOCK_GH_DIR/attest.fail.pqvolt-se-darwin-arm64"; run_once || true
check "unattested Secure Enclave helper: refused" refused_json v1.0.84
promo_se v1.0.85; echo refs/tags/v1.0.85 >"$MOCK_GH_DIR/attest.ref.pqvolt-se-darwin-arm64"; run_once || true
check "Secure Enclave helper built by the tag run: refused" refused_json v1.0.85
promo_se v1.0.86; sed -i 's/{"name": "pqvolt-se-darwin-arm64", "kind": "helper", "platform": "darwin-arm64", "variant": "se"/{"name": "pqvolt-se-darwin-arm64", "kind": "file"/' "$(assets v1.0.86)/release-unsigned.json"
run_once || true
check "helper listed as kind file (dodging the check): pqvolt refuses to sign" bash -c 'test ! -e "$0/release.json" && grep -q "REFUSED v1.0.86" "$1"' "$(assets v1.0.86)" "$MOCK_CURL_LOG"

echo "3g. the rolling dev release: signed with the dev key from the vault, same invariants plus develop-only"
# dev_rel [prerelease=true]: a fresh dev release (no APK) with release-unsigned.json, a release key and a dev key
dev_rel() {
  reset; mkdir -p "$(dirname "$RKEY")" "$(dirname "$DKEY")"
  pqvolt release-key generate --out "$RKEY" >/dev/null
  pqvolt release-key generate --out "$DKEY" >"$T/devkeygen.log"
  DEVSEED=$(sed -n 2p "$DKEY")
  mk_release dev "${1:-true}"; no_apk dev; mk_json dev 1.0.25.3
  echo 7 >"$MOCK_GH_DIR/releases/dev/id"
}
refused_dev() { # nothing signed, a refusal alert for dev, nothing sent to release-key sign
  local a; a=$(assets dev)
  test ! -e "$a/release.json" && test ! -e "$a/release.json.sig" && grep -q "REFUSED dev" "$MOCK_CURL_LOG" &&
    ! grep -q "release-key sign" "$MOCK_VAULT/calls.log"
}
dev_rel; run_once || bad "signer exited non-zero"
a=$(assets dev)
check "dev: release.json and release.json.sig uploaded" test -s "$a/release.json" -a -s "$a/release.json.sig"
check "dev: signature verifies with the dev key" pqvolt release-key verify --key "$DKEY" "$a/release.json"
check "dev: ... and NOT with the release key" bash -c '! pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null 2>&1' "$RKEY" "$a"
check "dev: signature uploaded before release.json" test "$(grep -E 'UPLOAD dev release\.json' "$MOCK_GH_DIR/uploads.log" | cut -d' ' -f3 | tr '\n' ' ')" = "release.json.sig release.json "
check "dev: only the two json files uploaded (no APK, no SHA256SUMS)" test "$(cut -d' ' -f3 "$MOCK_GH_DIR/uploads.log" | LC_ALL=C sort | tr '\n' ' ')" = "release.json release.json.sig "
check "dev: release.json keeps release-unsigned.json's assets, release dev" bash -c 'test "$(jq -c .assets "$0/release.json")" = "$(jq -c .assets "$0/release-unsigned.json")" && test "$(jq -r .release "$0/release.json")" = dev' "$a"
check "dev: release-unsigned.json attested at refs/heads/develop (not a tag ref) at its commit" grep -q -- "attestation verify .*release-unsigned.json .*--source-ref refs/heads/develop --source-digest $COMMIT --deny-self-hosted-runners" "$MOCK_GH_DIR/calls.log"
check "dev: no tag-ref attestation asked" bash -c '! grep -q "source-ref refs/tags/" "$0"' "$MOCK_GH_DIR/calls.log"
check "dev: the binary attested at develop at that commit" grep -q -- "attestation verify .*/pqvolt-linux-amd64 .*--source-ref refs/heads/develop --source-digest $COMMIT" "$MOCK_GH_DIR/calls.log"
check "dev: its commit checked against develop" grep -qx -- "api repos/test-org/test-repo/compare/develop...$COMMIT" "$MOCK_GH_DIR/calls.log"
check "dev: vault: the dev project, never the release project" bash -c 'grep -q -- "run -q -p pqvolt-dev-signing -e default -- /opt/signer/bin/release-sign.sh DEV_SIGNING_KEY dev " "$0" && ! grep -q "pqvolt-release-signing" "$0"' "$MOCK_VAULT/calls.log"
check "dev: sign told the expected release dev" grep -q -- "release-key sign --key .* --release dev --from " "$MOCK_VAULT/calls.log"
check "dev: ntfy 'dev release.json signed' with the dev key" grep -q "pqvolt dev release.json signed.*(prerelease): release.json sha256 .* signed with the dev key" "$MOCK_CURL_LOG"
check "dev: the dev key never in logs/ntfy/calls" bash -c '! grep -qF "$0" "$1" "$2" "$3" "$4"' "$DEVSEED" "$T/out.log" "$MOCK_CURL_LOG" "$MOCK_VAULT/calls.log" "$MOCK_GH_DIR/calls.log"
check "dev: token/topic never in logs" no_secrets_in_log
check "dev: tmp key and work dirs removed" no_leftovers
check "dev: release id recorded with the signed content" test "$(cat "$STATE_DIR/dev-signed/7")" = "$(sha256sum "$a/release-unsigned.json" | cut -d' ' -f1)"
u=$(uploads); n=$(wc -l <"$MOCK_CURL_LOG")
run_once || bad "second run exited non-zero"
check "dev: idempotent: nothing uploaded, no notification" bash -c 'test "$(wc -l <"$0")" = "$1" && test "$(wc -l <"$2")" = "$3"' "$MOCK_GH_DIR/uploads.log" "$u" "$MOCK_CURL_LOG" "$n"
rm "$a/release.json.sig"; cp "$a/release.json" "$T/rj.before"
run_once || bad "repair run exited non-zero"
check "dev: lost signature re-made, same bytes, no 'replaced' alert" bash -c 'pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null && cmp -s "$1/release.json" "$2" && test "$(grep -c "release.json replaced" "$3" || true)" = 0' "$DKEY" "$a" "$T/rj.before" "$MOCK_CURL_LOG"
# A new develop push re-creates the release (new id, new build): signed again, normally.
rm -f "$a/release.json" "$a/release.json.sig"; sed -i 's/"build": 77/"build": 78/' "$a/release-unsigned.json"; echo 8 >"$MOCK_GH_DIR/releases/dev/id"
run_once || bad "re-created run exited non-zero"
check "dev: re-created release (new id, new content) signed again" bash -c 'pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null && jq -e ".build == 78" "$1/release.json" >/dev/null' "$DKEY" "$a"
check "dev: only the newest release id kept in the state" test "$(ls "$STATE_DIR/dev-signed")" = 8
# The SAME release (same id) later holds other content: never signed twice for different content.
rm -f "$a/release.json" "$a/release.json.sig"; sed -i 's/"build": 78/"build": 79/' "$a/release-unsigned.json"
run_once || true
check "dev: same release id, other content: refused and alerted, nothing signed" bash -c 'test ! -e "$0/release.json" && grep -q "REFUSED dev" "$1" && grep -q "signed dev release changed" "$1"' "$a" "$MOCK_CURL_LOG"

dev_rel false; run_once || true
check "dev: not a prerelease: refused" refused_dev
dev_rel; echo fail >"$MOCK_GH_DIR/attest.mode"; run_once || true
check "dev: unattested release-unsigned.json: refused" refused_dev
dev_rel; echo refs/tags/dev >"$MOCK_GH_DIR/attest.ref.release-unsigned.json"; run_once || true
check "dev: release-unsigned.json attested for a tag ref only, not develop: refused" refused_dev
dev_rel; echo 0123456789012345678901234567890123456789 >"$MOCK_GH_DIR/attest.commit"; run_once || true
check "dev: attested at another commit than it names: refused" refused_dev
dev_rel; echo diverged >"$MOCK_GH_DIR/compare.status"; run_once || true
check "dev: commit not on develop (off-develop): refused" refused_dev
dev_rel; echo ahead >"$MOCK_GH_DIR/compare.status"; run_once || true
check "dev: commit ahead of develop: refused" refused_dev
dev_rel; echo identical >"$MOCK_GH_DIR/compare.status"; run_once || bad "signer exited non-zero"
check "dev: commit = develop's head: signed" pqvolt release-key verify --key "$DKEY" "$(assets dev)/release.json"
dev_rel; echo behind >"$MOCK_GH_DIR/compare.status"; run_once || bad "signer exited non-zero"
check "dev: commit an ancestor of develop's head (ruling): signed" pqvolt release-key verify --key "$DKEY" "$(assets dev)/release.json"
dev_rel; echo refs/tags/dev >"$MOCK_GH_DIR/attest.ref.pqvolt-linux-amd64"; run_once || true
check "dev: binary not attested at develop: refused" refused_dev
dev_rel; touch "$MOCK_GH_DIR/attest.fail.pqvolt-linux-amd64"; run_once || true
check "dev: unattested binary: refused" refused_dev
dev_rel; printf 'swapped\n' >"$(assets dev)/pqvolt-linux-amd64"; run_once || true
check "dev: binary differs from release-unsigned.json: refused" refused_dev
dev_rel; sed -i 's/"channel": "dev"/"channel": "rc"/' "$(assets dev)/release-unsigned.json"; run_once || true
check "dev: release-unsigned.json not channel dev: refused" refused_dev
dev_rel; sed -i 's/"release": "dev"/"release": "v1.0.99"/' "$(assets dev)/release-unsigned.json"; run_once || true
check "dev: release-unsigned.json of another release: refused" refused_dev
dev_rel; rm "$DKEY"; run_once || true
check "dev: dev key project missing: error alert, nothing signed" bash -c 'test ! -e "$0/release.json" && grep -q "dev key unavailable (vault project pqvolt-dev-signing" "$1" && ! grep -q "release-key sign" "$2"' "$(assets dev)" "$MOCK_CURL_LOG" "$MOCK_VAULT/calls.log"
check "dev: ... and the release key was not used instead" bash -c '! grep -q "pqvolt-release-signing" "$0"' "$MOCK_VAULT/calls.log"
dev_rel; rm "$RKEY"; run_once || bad "signer exited non-zero"
check "dev: the release key is not needed for dev" pqvolt release-key verify --key "$DKEY" "$(assets dev)/release.json"
# a tag never uses the dev key
reset; mkdir -p "$(dirname "$RKEY")" "$(dirname "$DKEY")"; pqvolt release-key generate --out "$RKEY" >/dev/null; pqvolt release-key generate --out "$DKEY" >/dev/null
mk_release v1.0.90; no_apk v1.0.90; mk_json v1.0.90 1.0.90; run_once || bad "signer exited non-zero"
check "tag: signed with the release key, the dev project untouched" bash -c 'pqvolt release-key verify --key "$0" "$1/release.json" >/dev/null && ! grep -q "pqvolt-dev-signing" "$2"' "$RKEY" "$(assets v1.0.90)" "$MOCK_VAULT/calls.log"
# other names are not dev
reset; mk_release devx true; run_once || true
check "a release named devx (neither v* nor dev) is ignored" bash -c '! grep -q "releases/tags/devx" "$0"' "$MOCK_GH_DIR/calls.log"

echo "4. attestation verification failure"
reset; mk_release v1.0.26; echo fail >"$MOCK_GH_DIR/attest.mode"
run_once || bad "signer exited non-zero"
check "not signed" test ! -e "$(assets v1.0.26)/$SIGNED"
check "keystore project never opened" bash -c '! grep -q nvolt-android-signing "$0"' "$MOCK_VAULT/calls.log"
check "refusal alert sent" test "$(ntfy_count 'REFUSED v1.0.26')" = 1
check "nothing uploaded" test "$(uploads)" = 0
check "token/topic never in logs" no_secrets_in_log

echo "5. rate-limited alerts"
run_once || true
check "repeat within the hour: suppressed" test "$(ntfy_count 'REFUSED v1.0.26')" = 1
check "suppression logged" grep -q "alert suppressed" "$T/out.log"
touch -d '2 hours ago' "$STATE_DIR"/alerts/*
run_once || true
check "after an hour: sent again" test "$(ntfy_count 'REFUSED v1.0.26')" = 2

echo "6. attestation for another ref (gh exit 0, wrong ref in JSON)"
reset; mk_release v1.0.27; echo wrongref >"$MOCK_GH_DIR/attest.mode"
run_once || true
check "refused, not signed" bash -c 'test ! -e "$0" && grep -q "REFUSED v1.0.27" "$1"' "$(assets v1.0.27)/$SIGNED" "$MOCK_CURL_LOG"

echo "7. tag and checksum checks"
reset; mk_release 'v1.0.28;x'; mk_release v1.0.29
echo "0000000000000000000000000000000000000000000000000000000000000000  $UNSIGNED" >"$(assets v1.0.29)/SHA256SUMS"
run_once || true
check "bad tag refused" test "$(ntfy_count 'REFUSED v1.0.28;x')" = 1
check "unsigned/SHA256SUMS mismatch refused" test "$(ntfy_count 'REFUSED v1.0.29')" = 1
check "neither signed" test "$(uploads)" = 0

echo "8. wrong certificate constant"
reset; mk_release v1.0.30
sed -i "s|^EXPECTED_CERT=.*|EXPECTED_CERT=$REAL_CERT|" "$SIGNER_CONF"
run_once || true
check "refused" test "$(ntfy_count 'REFUSED v1.0.30')" = 1
check "not uploaded" test "$(uploads)" = 0
check "alert names the unexpected cert" grep -q "unexpected certificate $TEST_CERT" "$MOCK_CURL_LOG"
check "tmp keystore removed after refusal" no_leftovers

echo "9. one failing release does not block the others"
reset; mk_release v1.0.31; mk_release v1.0.32
# v1.0.31 fails attestation (mock: per-run mode is global, so break its APK hash vs SHA256SUMS instead)
echo "1111111111111111111111111111111111111111111111111111111111111111  $UNSIGNED" >"$(assets v1.0.31)/SHA256SUMS"
run_once || true
check "v1.0.31 refused" test "$(ntfy_count 'REFUSED v1.0.31')" = 1
check "v1.0.32 signed in the same pass" test -f "$(assets v1.0.32)/$SIGNED"

echo "10. errors: alerted and rate-limited"
reset; mk_release v1.0.33; touch "$MOCK_GH_DIR/upload.fail"
run_once || true
check "error alert sent" test "$(ntfy_count 'signer error (v1.0.33)')" = 1
check "tmp dirs removed after error" no_leftovers
run_once || true
check "identical error suppressed" test "$(ntfy_count 'signer error (v1.0.33)')" = 1
rm "$MOCK_GH_DIR/upload.fail"
run_once || true
check "recovers on the next pass" test -f "$(assets v1.0.33)/$SIGNED"
check "token never in logs" no_secrets_in_log

echo "11. drafts, and tags that are neither v* nor the dev release, ignored (an unsigned dev prerelease without release-unsigned.json: nothing to do)"
reset; mk_release v1.0.34 false true; mk_release dev
run_once || bad "signer exited non-zero"
check "nothing signed, no alerts" bash -c 'test "$(wc -l <"$0")" = 0 && test ! -s "$1"' "$MOCK_GH_DIR/uploads.log" "$MOCK_CURL_LOG"

echo "12. lock against concurrent runs"
reset; mk_release v1.0.35
exec 8>>"$STATE_DIR/signer.lock"; flock -n 8
run_once || true
exec 8>&-
check "skipped while locked" bash -c 'grep -q "holds the lock" "$0" && test ! -e "$1"' "$T/out.log" "$(assets v1.0.35)/$SIGNED"
run_once || true
check "runs after the lock is released" test -f "$(assets v1.0.35)/$SIGNED"

echo "13. secrets project missing or not granted"
reset; mk_release v1.0.36; rm "$MOCK_VAULT/pqvolt-signer.env"
rc=0; run_once || rc=$?
check "pass fails" test "$rc" != 0
check "no GitHub calls" test ! -s "$MOCK_GH_DIR/calls.log"
check "no heartbeat -> unhealthy" bash -c '! /opt/signer/bin/healthcheck.sh >/dev/null'


# --- listener (ntfy trigger) -------------------------------------------------------
# Short timings for the tests; the real values are in signer.conf.
listen_conf() {
  sed -i -e 's|^TRIGGER_MIN_GAP=.*|TRIGGER_MIN_GAP=2|' -e 's|^FALLBACK_INTERVAL=.*|FALLBACK_INTERVAL=3600|' \
         -e 's|^CHECK_RETRY=.*|CHECK_RETRY=3600|' -e 's|^STREAM_IDLE_TIMEOUT=.*|STREAM_IDLE_TIMEOUT=4|' \
         -e 's|^RECONNECT_MIN=.*|RECONNECT_MIN=1|' -e 's|^RECONNECT_MAX=.*|RECONNECT_MAX=4|' "$SIGNER_CONF"
}
setconf() { sed -i "s|^$1=.*|$1=$2|" "$SIGNER_CONF"; }
start_listener() { "$SIGNER" --listen >>"$T/listen.log" 2>&1 & LP=$!; }
stop_listener() { LRC=0; kill -TERM "$LP" 2>/dev/null || true; wait "$LP" || LRC=$?; LP=""; }
# wait_for <seconds> <command...>
wait_for() { local i n=$(( $1 * 5 )); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.2; done; return 1; }
logc() { grep -c -- "$1" "$T/listen.log" || true; }
logc_ge() { [ "$(logc "$1")" -ge "$2" ]; }
since_is() { [ "$(cat "$STATE_DIR/ntfy-since" 2>/dev/null)" = "$1" ]; }
# publish <message>: what CI does, straight into the mock ntfy's trigger topic
# (its own log, so the phone log only ever shows the signer's notifications).
publish() {
  printf 'url = "https://ntfy.test/%s"\n' "$TRIGGER" |
    MOCK_CURL_LOG=$T/trigger-posts.log curl -fsS --data-binary "$1" -K -
}
curl_procs() { grep -l 'mocks/cur[l]' /proc/[0-9]*/cmdline 2>/dev/null | wc -l; }
# The release.yml step that posts the trigger, extracted verbatim from the workflow.
CI_STEP=$ROOT/ci-trigger.sh
if [ -f "$RELEASE_WORKFLOW" ]; then
  awk '/# >>> signer-trigger/ {f = 1; next} /# <<< signer-trigger/ {f = 0} f' "$RELEASE_WORKFLOW" |
    sed 's/^          //' >"$CI_STEP"
fi
# run_ci <topic> <token> <server> <tag>: the step as Actions runs it (bash -e, pipefail).
run_ci() {
  local rc=0
  env -i PATH="$PATH" HOME="$HOME" MOCK_CURL_LOG="$T/trigger-posts.log" MOCK_NTFY_DIR="$MOCK_NTFY_DIR" \
    MOCK_CURL_ARGV="$MOCK_CURL_ARGV" TOPIC="$1" NTFY_TOKEN="$2" NTFY_SERVER="$3" TAG="$4" \
    bash --noprofile --norc -eo pipefail "$CI_STEP" >"$T/ci.out" 2>&1 || rc=$?
  return $rc
}

echo "14. listener: start check, ntfy trigger from the release.yml step, separate topics"
reset; listen_conf; mk_release v1.0.50
printf 'NTFY_AUTH=%s\n' "$AUTH" >>"$MOCK_VAULT/pqvolt-signer.env"
check "release.yml trigger step extracted" test -s "$CI_STEP"
start_listener
check "start check signs a waiting release (no trigger)" wait_for 120 test -f "$(assets v1.0.50)/$SIGNED"
check "subscribed" wait_for 30 grep -q "trigger stream: connected" "$T/listen.log"
check "stream = trigger topic on NTFY_SERVER, since the listener start" grep -qE "^https://ntfy.test/$TRIGGER/json\?since=[0-9]+	" "$MOCK_NTFY_DIR/connects.log"
check "ntfy token sent as bearer header (stream)" grep -q "	Bearer $AUTH\$" "$MOCK_NTFY_DIR/connects.log"
mk_release v1.0.51
run_ci "$TRIGGER" "" https://ntfy.test v1.0.51 || bad "CI step exited non-zero"
check "CI step posted 'release <tag> ready' to the trigger topic" grep -q "^https://ntfy.test/$TRIGGER			release v1.0.51 ready	\$" "$T/trigger-posts.log"
check "trigger -> check -> signed" wait_for 120 test -f "$(assets v1.0.51)/$SIGNED"
check "trigger logged with its (sanitised) text" grep -q 'trigger: message M00001 "release v1.0.51 ready"' "$T/listen.log"
check "last message id kept in the state volume" since_is M00001
check "phone notifications only on NTFY_TOPIC" wait_for 20 bash -c '! grep -v "^https://ntfy.test/$1	" "$0" && test "$(grep -c "	pqvolt v1.0.5[01] signed	" "$0")" = 2' "$MOCK_CURL_LOG" "$TOPIC"
check "no notification failed" bash -c '! grep -q "sending failed" "$0"' "$T/listen.log"
check "notifications carry the ntfy token" grep -q "	Bearer $AUTH\$" "$MOCK_CURL_LOG"
check "signer never posts to the trigger topic" test "$(wc -l <"$MOCK_NTFY_DIR/$TRIGGER.jsonl")" = 1
check "never subscribed to the phone topic" bash -c '! grep -q "/$1/" "$0"' "$MOCK_NTFY_DIR/connects.log" "$TOPIC"
check "healthy: stream alive" /opt/signer/bin/healthcheck.sh
stop_listener
check "SIGTERM: logged, exit 0" bash -c 'grep -q stopping "$0" && test "$1" = 0' "$T/listen.log" "$LRC"
sleep 0.5
check "stream curl stopped with the listener" test "$(curl_procs)" = 0
check "no secret in any curl argv" bash -c '! grep -qF -e "$1" -e "$2" -e "$3" -e "$4" "$0"' "$MOCK_CURL_ARGV" "$TOKEN" "$TOPIC" "$TRIGGER" "$AUTH"
check "token/topics never in logs" no_secrets_in_log

echo "15. untrusted triggers: fake tag, hostile text, junk lines, other topics"
reset; listen_conf
start_listener
check "start check done" wait_for 60 logc_ge "pass done" 1
check "subscribed" wait_for 30 grep -q "trigger stream: connected" "$T/listen.log"
publish "release v9.9.9 ready"
publish $'evil \e[31m$(touch '"$T"$'/pwned)\n`id`; rm -rf / "quote'
echo 'this is not json {' >>"$MOCK_NTFY_DIR/$TRIGGER.jsonl"
echo '{"id":"X1","time":1,"event":"message","topic":"some-other-topic","message":"release v1 ready"}' >>"$MOCK_NTFY_DIR/$TRIGGER.jsonl"
check "a fake trigger only causes a check" wait_for 60 logc_ge "pass done" 2
check "fake trigger: nothing signed, no notification, keystore never opened" bash -c 'test ! -s "$0" && test ! -s "$1" && ! grep -q nvolt-android-signing "$2"' "$MOCK_GH_DIR/uploads.log" "$MOCK_CURL_LOG" "$MOCK_VAULT/calls.log"
check "message text sanitised before logging" bash -c 'm=$(grep "trigger: message" "$0") && ! grep -q $'"'"'\e'"'"' <<<"$m" && ! grep -qF -e "\$(" -e "\`" -e ";" -e "\"quote" <<<"$m" && grep -q "trigger: message M00002 \"evil 31mtouch " <<<"$m"' "$T/listen.log"
check "nothing from the message executed" test ! -e "$T/pwned"
check "junk line ignored" grep -q "unreadable line ignored" "$T/listen.log"
check "other topic ignored" grep -q "message for another topic ignored" "$T/listen.log"
check "since stays on the last real message" since_is M00002
stop_listener

echo "15b. the dev trigger text 'release dev ready' wakes the signer, which signs the dev release"
reset; listen_conf
start_listener
check "start check done (no dev release yet)" wait_for 60 logc_ge "pass done" 1
check "subscribed" wait_for 30 grep -q "trigger stream: connected" "$T/listen.log"
mkdir -p "$(dirname "$RKEY")" "$(dirname "$DKEY")"; pqvolt release-key generate --out "$DKEY" >/dev/null
mk_release dev true; rm "$(assets dev)/$UNSIGNED"; (cd "$(assets dev)" && sha256sum pqvolt-linux-amd64 >SHA256SUMS); mk_json dev 1.0.25.3
check "nothing signed before the trigger" test ! -e "$(assets dev)/release.json"
publish "release dev ready"
check "dev trigger: release.json signed with the dev key" wait_for 60 test -s "$(assets dev)/release.json"
check "  ... and it verifies with the dev key" pqvolt release-key verify --key "$DKEY" "$(assets dev)/release.json"
stop_listener

echo "16. flood: triggers coalesce (one check per TRIGGER_MIN_GAP), never concurrent"
reset; listen_conf; setconf TRIGGER_MIN_GAP 4
start_listener
check "subscribed" wait_for 60 grep -q "trigger stream: connected" "$T/listen.log"
for i in $(seq 1 40); do publish "release v1.0.$i ready"; done
check "all 40 messages consumed" wait_for 60 since_is M00040
check "flood led to a check" wait_for 30 logc_ge "check (.* trigger message" 1
sleep 5
nchk=$(logc "^[0-9-]* [0-9:]* check (")
check "40 triggers -> few checks ($nchk incl. start)" test "$nchk" -le 5
gaps_ok() {
  local prev="" t
  while read -r t; do
    if [ -n "$prev" ] && [ $((t - prev)) -lt 4 ]; then return 1; fi
    prev=$t
  done < <(grep "^[0-9-]* [0-9:]* check (" "$T/listen.log" | cut -c1-19 | while read -r d; do date -d "$d" +%s; done)
}
check "checks start >= TRIGGER_MIN_GAP apart" gaps_ok
check "trigger log lines capped" test "$(logc "trigger: message")" -le $((3 * nchk))
check "rest noted as coalesced" grep -q "coalesced into the next check" "$T/listen.log"
mk_release v1.0.57
exec 8>>"$STATE_DIR/signer.lock"; flock -n 8
publish "release v1.0.57 ready"
check "no check while another pass holds the lock" wait_for 30 grep -q "holds the lock" "$T/listen.log"
check "  ... and nothing signed meanwhile" test ! -e "$(assets v1.0.57)/$SIGNED"
exec 8>&-
check "pending trigger retried once the lock is free" wait_for 120 test -f "$(assets v1.0.57)/$SIGNED"
stop_listener

echo "17. reconnect with ?since=<last id>: nothing missed, nothing twice; restart resumes"
reset; listen_conf
start_listener
check "subscribed" wait_for 60 grep -q "trigger stream: connected" "$T/listen.log"
publish "one"
check "first trigger received" wait_for 30 since_is M00001
touch "$MOCK_NTFY_DIR/down"
check "connection loss noticed" wait_for 30 grep -qE "connection (failed|closed)" "$T/listen.log"
MOCK_NTFY_IGNORE_DOWN=1 publish "two"; MOCK_NTFY_IGNORE_DOWN=1 publish "three"
rm -f "$MOCK_NTFY_DIR/down"
check "messages sent while offline arrive after reconnect" wait_for 60 since_is M00003
check "reconnect asked ?since=M00001" test "$(sed -n 2p "$MOCK_NTFY_DIR/connects.log" | cut -f1)" = "https://ntfy.test/$TRIGGER/json?since=M00001"
check "each message handled exactly once" bash -c 'for m in M00001 M00002 M00003; do test "$(grep -c "trigger: message $m " "$0")" = 1 || exit 1; done' "$T/listen.log"
check "replayed messages caused a check" wait_for 30 logc_ge "check (2 trigger message" 1
stop_listener
start_listener
check "restart: start check again" wait_for 60 logc_ge "check (start)" 2
check "restart: resumes ?since=M00003 from the state volume" wait_for 30 bash -c 'test "$(tail -n 1 "$0" | cut -f1)" = "$1"' "$MOCK_NTFY_DIR/connects.log" "https://ntfy.test/$TRIGGER/json?since=M00003"
sleep 2
check "restart: old messages not handled again" test "$(logc "trigger: message")" = 3
publish "drop test"; touch "$MOCK_NTFY_DIR/drop"
check "dropped stream: reconnect, still in order" wait_for 30 since_is M00004
stop_listener

echo "18. ntfy down: backoff, start + fallback checks still run; dead stream detected"
reset; listen_conf; setconf FALLBACK_INTERVAL 4; touch "$MOCK_NTFY_DIR/down"
start_listener
check "start check runs although ntfy is down" wait_for 60 logc_ge "pass done" 1
mk_release v1.0.54
check "fallback check signs without any trigger" wait_for 120 test -f "$(assets v1.0.54)/$SIGNED"
check "fallback check logged" grep -q "check (fallback" "$T/listen.log"
check "backoff 1 2 4 4 (RECONNECT_MIN..MAX)" wait_for 30 bash -c 'test "$(grep -o "next try in [0-9]*s" "$0" | head -4 | tr -dc "0-9 \n" | tr -s " \n" " ")" = " 1 2 4 4 "' "$T/listen.log"
check "curl error logged without secrets" grep -q "connection failed (curl exit 7: curl: (7) Failed to connect to ntfy.test" "$T/listen.log"
check "no subscription while down" test ! -s "$MOCK_NTFY_DIR/connects.log"
signed_n=$(grep -c "UPLOAD v1.0.54 $SIGNED" "$MOCK_GH_DIR/uploads.log")
rm -f "$MOCK_NTFY_DIR/down"
check "subscribes when ntfy is back" wait_for 30 grep -q "trigger stream: connected" "$T/listen.log"
touch "$MOCK_NTFY_DIR/stall"
check "silent stream (no keepalive) -> reconnect" wait_for 30 grep -q "nothing received for 4s" "$T/listen.log"
rm -f "$MOCK_NTFY_DIR/stall"
check "  ... and subscribed again" wait_for 30 bash -c 'test "$(wc -l <"$0")" -ge 2' "$MOCK_NTFY_DIR/connects.log"
check "repeated fallback checks stay idempotent" test "$(grep -c "UPLOAD v1.0.54 $SIGNED" "$MOCK_GH_DIR/uploads.log")" = "$signed_n"
stop_listener
check "token/topics never in logs" no_secrets_in_log

echo "19. topics: trigger topic missing, or equal to the phone topic"
reset; listen_conf; mk_release v1.0.55
sed -i '/^PQVOLT_SIGNER_TOPIC=/d' "$MOCK_VAULT/pqvolt-signer.env"
start_listener
check "no trigger topic: start check still signs" wait_for 120 test -f "$(assets v1.0.55)/$SIGNED"
check "no trigger topic: logged, no subscription" wait_for 30 bash -c 'grep -q "PQVOLT_SIGNER_TOPIC is not in vault project" "$0" && test ! -s "$1"' "$T/listen.log" "$MOCK_NTFY_DIR/connects.log"
stop_listener
reset; listen_conf; mk_release v1.0.56
sed -i "s|^PQVOLT_SIGNER_TOPIC=.*|PQVOLT_SIGNER_TOPIC=$TOPIC|" "$MOCK_VAULT/pqvolt-signer.env"
rc=0; run_once || rc=$?
check "equal topics: the pass refuses to run" bash -c 'test "$0" != 0 && grep -q "are the same topic" "$1"' "$rc" "$T/out.log"
check "equal topics: nothing signed, nothing posted" bash -c 'test ! -e "$0" && test ! -s "$1"' "$(assets v1.0.56)/$SIGNED" "$MOCK_CURL_LOG"
start_listener
check "equal topics: listener does not subscribe" wait_for 60 grep -q "not subscribing (the phone topic must never be the trigger topic)" "$T/listen.log"
stop_listener
check "  ... no connection" test ! -s "$MOCK_NTFY_DIR/connects.log"
check "topics never in logs" no_secrets_in_log

echo "20. healthcheck: stream alive OR last check < FALLBACK_INTERVAL + 2 h"
reset
date +%s >"$STATE_DIR/heartbeat"; touch -d '30 hours ago' "$STATE_DIR/heartbeat"
check "old check, no stream: unhealthy" bash -c '! /opt/signer/bin/healthcheck.sh >/dev/null'
touch "$STATE_DIR/stream.alive"
check "stream alive: healthy" /opt/signer/bin/healthcheck.sh
touch -d '10 minutes ago' "$STATE_DIR/stream.alive"
check "stream silent + old check: unhealthy" bash -c '! /opt/signer/bin/healthcheck.sh >/dev/null'
touch -d '25 hours ago' "$STATE_DIR/heartbeat"
check "check 25 h ago: healthy" /opt/signer/bin/healthcheck.sh

echo "21. release.yml trigger step: masking, soft failure, skip without secret"
reset
rc=0; run_ci "$TRIGGER" "$AUTH" https://ntfy.test/ v1.0.60 || rc=$?
check "posted with the token as bearer header" bash -c 'test "$0" = 0 && grep -q "^https://ntfy.test/$1			release v1.0.60 ready	Bearer $2\$" "$3"' "$rc" "$TRIGGER" "$AUTH" "$T/trigger-posts.log"
check "topic and token masked first (::add-mask::)" bash -c 'test "$(sed -n 1p "$0")" = "::add-mask::$1" && test "$(sed -n 2p "$0")" = "::add-mask::$2"' "$T/ci.out" "$TRIGGER" "$AUTH"
check "topic/token in no other output line" bash -c '! grep -v "^::add-mask::" "$0" | grep -qF -e "$1" -e "$2"' "$T/ci.out" "$TRIGGER" "$AUTH"
check "topic/token never in curl argv (config on stdin)" bash -c '! grep -qF -e "$1" -e "$2" "$0"' "$MOCK_CURL_ARGV" "$TRIGGER" "$AUTH"
: >"$MOCK_CURL_ARGV"
rc=0; run_ci "" "" https://ntfy.sh v1.0.61 || rc=$?
check "no secret: notice, exit 0, no request" bash -c 'test "$0" = 0 && grep -q "^::notice title=pqvolt-signer::secret PQVOLT_SIGNER_TOPIC is not set" "$1" && test ! -s "$2"' "$rc" "$T/ci.out" "$MOCK_CURL_ARGV"
touch "$MOCK_NTFY_DIR/down"
rc=0; run_ci "$TRIGGER" "" https://ntfy.test v1.0.62 || rc=$?
check "ntfy down: warning, exit 0 (release not failed)" bash -c 'test "$0" = 0 && grep -q "^::warning title=pqvolt-signer::ntfy post failed" "$1"' "$rc" "$T/ci.out"
rm -f "$MOCK_NTFY_DIR/down"; : >"$MOCK_CURL_ARGV"
rc=0; run_ci 'bad topic"x' "" https://ntfy.test v1.0.63 || rc=$?
check "invalid topic: warning, no request" bash -c 'test "$0" = 0 && grep -q "not a valid ntfy topic" "$1" && test ! -s "$2"' "$rc" "$T/ci.out" "$MOCK_CURL_ARGV"
rc=0; run_ci "$TRIGGER" "" http://plain.example v1.0.64 || rc=$?
check "non-https server: warning, no request" bash -c 'test "$0" = 0 && grep -q "must be an https:// URL" "$1" && test ! -s "$2"' "$rc" "$T/ci.out" "$MOCK_CURL_ARGV"
job=$(awk '/^  signer-trigger:/ {f = 1} f && /^  [a-z-]+:$/ && !/signer-trigger/ {f = 0} f' "$RELEASE_WORKFLOW")
check "job: after github-release, tags (push) and the develop dev release only, no permissions" bash -c 'grep -q "needs: \[version, github-release\]" <<<"$0" && grep -q "permissions: {}" <<<"$0" && grep -q "github.event_name == '"'"'push'"'"'" <<<"$0" && grep -q "startsWith(github.ref, '"'"'refs/tags/v'"'"')" <<<"$0" && grep -q "github.ref == '"'"'refs/heads/develop'"'"'" <<<"$0" && grep -q "needs.github-release.result == '"'"'success'"'"'" <<<"$0"' "$job"
rc=0; run_ci "$TRIGGER" "" https://ntfy.test dev || rc=$?
check "dev: 'release dev ready' posted, accepted by the step" bash -c 'test "$0" = 0 && grep -q "^https://ntfy.test/$1			release dev ready	" "$2"' "$rc" "$TRIGGER" "$T/trigger-posts.log"
check "job: secret only via env" bash -c '! grep -q "secrets\." <<<"$(grep -v "^          [A-Z_]*: \${{ secrets\.[A-Z_]* }}\$" <<<"$0")"' "$job"

echo
echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
