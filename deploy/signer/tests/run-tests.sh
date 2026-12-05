#!/usr/bin/env bash
# Signer tests: run INSIDE the signer image (deploy/signer/test.sh does that).
# Real apksigner/zipalign/keytool/jq/flock, a throwaway keystore generated here,
# and PATH shims for gh, curl and pqvolt (tests/mocks). No network, no real
# releases, no real vault.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SIGNER=/opt/signer/bin/signer.sh
ROOT=$(mktemp -d "${WORK_DIR:-/work}/signer-tests.XXXXXX")
trap 'rm -rf "$ROOT"' EXIT
export PATH="$HERE/mocks:$PATH"

TOKEN=ghp_TESTTOKEN_must_never_appear_in_logs_123
TOPIC=secret-topic-must-not-appear-77
UNSIGNED=pqvolt-android-unsigned.apk
SIGNED=pqvolt-android.apk
REAL_CERT=c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a

pass=0 fail=0
ok()   { pass=$((pass + 1)); echo "  ok   $*"; }
bad()  { fail=$((fail + 1)); echo "  FAIL $*"; }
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
         MOCK_CURL_LOG=$T/ntfy.log SIGNER_CONF=$T/signer.conf NVOLT_CONFIG=$T/nvolt
  mkdir -p "$STATE_DIR" "$WORK_DIR" "$MOCK_GH_DIR/releases" "$MOCK_VAULT"
  : >"$MOCK_CURL_LOG"; : >"$MOCK_GH_DIR/calls.log"; : >"$MOCK_GH_DIR/uploads.log"; : >"$MOCK_VAULT/calls.log"
  sed -e 's|^REPO=.*|REPO=test-org/test-repo|' \
      -e "s|^EXPECTED_CERT=.*|EXPECTED_CERT=$TEST_CERT|" \
      -e 's|^NTFY_SERVER=.*|NTFY_SERVER=https://ntfy.test|' /etc/signer/signer.conf >"$SIGNER_CONF"
  printf 'GH_TOKEN=%s\nNTFY_TOPIC=%s\n' "$TOKEN" "$TOPIC" >"$MOCK_VAULT/pqvolt-signer.env"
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
no_secrets_in_log() { ! grep -qF -e "$TOKEN" -e "$TOPIC" -e testpass "$T/out.log"; }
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

echo "11. drafts and non-v tags ignored"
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

echo "14. service loop: repeats every INTERVAL, stops cleanly on SIGTERM"
reset; mk_release v1.0.37
sed -i 's|^INTERVAL=.*|INTERVAL=1|' "$SIGNER_CONF"
"$SIGNER" >"$T/loop.log" 2>&1 & lp=$!
for _ in $(seq 1 60); do [ "$(grep -c 'pass done' "$T/loop.log")" -ge 3 ] && break; sleep 0.5; done
kill -TERM "$lp"; rc=0; wait "$lp" || rc=$?
check "several passes ran" test "$(grep -c 'pass done' "$T/loop.log")" -ge 3
check "signed once, then idle" test "$(grep -c "UPLOAD v1.0.37 $SIGNED" "$MOCK_GH_DIR/uploads.log")" = 1
check "SIGTERM: logged and exit 0" bash -c 'grep -q stopping "$0" && test "$1" = 0' "$T/loop.log" "$rc"

echo
echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
