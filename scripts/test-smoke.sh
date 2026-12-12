#!/usr/bin/env bash
# Fixture tests for the release smoke scripts (rc2 item 27 B):
#   scripts/smoke-artifact.sh   (outcome classification, on fake binaries)
#   scripts/smoke-release.sh    (per-target orchestration and records)
#   scripts/check-smoke-results.sh (the github-release gate)
# No network, no real pqvolt needed. With SMOKE_REAL_BIN=<a pqvolt built for
# this machine> it also runs the full smoke test (software + hybrid round
# trip) of that binary. Run: scripts/test-smoke.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0

ok() { echo "PASS: $1"; pass=$((pass + 1)); }
ko() {
	echo "FAIL: $1"
	[ -f "$tmp/out.log" ] && sed 's/^/    /' "$tmp/out.log"
	fail=$((fail + 1))
}
# expect CODE DESC CMD...
expect() {
	local want=$1 desc=$2 got=0
	shift 2
	"$@" >"$tmp/out.log" 2>&1 || got=$?
	if [ "$got" -eq "$want" ]; then ok "$desc (exit $got)"; else ko "$desc (want exit $want, got $got)"; fi
}
# expect_out REGEX DESC: the last command's output matches REGEX
expect_out() {
	if grep -Eq -- "$1" "$tmp/out.log"; then ok "$2"; else ko "$2 (no /$1/ in output)"; fi
}

# --- fake pqvolt ---------------------------------------------------------------
# Behaviour picked by its file name: fake-<load>[-v<version>], load one of
# notpm tpm dlopen panic hang noembed stub signal.
mkdir -p "$tmp/fakes"
fake() {
	local f="$tmp/fakes/$1"
	cat >"$f" <<'EOF'
#!/usr/bin/env bash
name=$(basename "$0"); load=${name#fake-}; load=${load%%-v*}
ver=v1.2.3; case "$name" in *-v*) ver=${name##*-v} ;; esac
case "$1" in
version) echo "banner $ver"; exit 0 ;;
--version) echo "pqvolt $ver"; exit 0 ;;
pkcs11)
	case "$load" in
	notpm) echo "Error: failed to list PKCS#11 keys: C_Initialize: CKR_FUNCTION_FAILED"; exit 1 ;;
	notpm0) printf 'Module: built-in TPM (wolfPKCS11)\n  Could not list this module: C_Initialize: CKR_FUNCTION_FAILED\n'; exit 0 ;;
	hex0) printf 'Module: built-in TPM (wolfPKCS11)\n  Could not list this module: C_Initialize: 0x6\n'; exit 0 ;;
	tpm) printf 'Module: built-in TPM (wolfPKCS11)\n  wolfPKCS11  no key yet\n'; exit 0 ;;
	dlopen) echo "Error: failed to list PKCS#11 keys: LoadLibrary: The specified module could not be found."; exit 1 ;;
	panic) echo "panic: runtime error: invalid memory address"; exit 2 ;;
	signal) echo "SIGSEGV: segmentation violation"; exit 2 ;;
	hang) sleep 30; exit 0 ;;
	noembed) echo "Error: failed to list PKCS#11 keys: this pqvolt was built without an embedded PKCS#11 module; rebuild"; exit 1 ;;
	stub) echo "Error: this pqvolt was not built with PKCS#11 support; use a build with PKCS#11 support"; exit 1 ;;
	esac ;;
esac
exit 0
EOF
	chmod +x "$f"
	echo "$f"
}
sa="$here/smoke-artifact.sh"

expect 0 "artifact: clean no-TPM error passes" "$sa" --version v1.2.3 --load embedded --no-roundtrip "$(fake fake-notpm)"
expect_out '^SMOKE-LOAD: no-TPM \(C_Initialize: CKR_FUNCTION_FAILED\)' "artifact: no-TPM outcome recorded"
expect 0 "artifact: exit-0 'Could not list this module: C_Initialize: CKR_*' passes (tpm-static)" "$sa" --load auto --no-roundtrip "$(fake fake-notpm0)"
expect_out '^SMOKE-LOAD: no-TPM \(C_Initialize: CKR_FUNCTION_FAILED\)' "artifact: exit-0 no-TPM outcome recorded"
expect 1 "artifact: exit-0 'Could not list' with a bare hex code fails" "$sa" --load auto --no-roundtrip "$(fake fake-hex0)"
expect 0 "artifact: listed TPM token passes" "$sa" --load embedded --no-roundtrip "$(fake fake-tpm)"
expect_out '^SMOKE-LOAD: TPM$' "artifact: TPM outcome recorded"
expect 0 "artifact: --tpm-if-present without a TPM skips the TPM round trip" "$sa" --load embedded --tpm-if-present embedded --no-roundtrip "$(fake fake-notpm)"
expect_out '^SMOKE-TPM: skipped \(no TPM: no-TPM' "artifact: TPM round trip skip recorded"
expect 1 "artifact: --tpm-if-present with a TPM runs the round trip (fake cannot)" "$sa" --load embedded --tpm-if-present embedded --no-roundtrip "$(fake fake-tpm)"
expect_out 'no wolfPKCS11 token listed|pkcs11 generate|SMOKE: FAIL' "artifact: TPM round trip attempted"
expect 1 "artifact: module load error (LoadLibrary) fails" "$sa" --load embedded --no-roundtrip "$(fake fake-dlopen)"
expect 1 "artifact: Go panic in module load fails" "$sa" --load embedded --no-roundtrip "$(fake fake-panic)"
expect 1 "artifact: signal in module load fails" "$sa" --load module:"$(fake fake-tpm)" --no-roundtrip "$(fake fake-signal)"
expect 1 "artifact: hanging module load fails" "$sa" --timeout 1 --load auto --no-roundtrip "$(fake fake-hang)"
expect 1 "artifact: wrong version fails" "$sa" --version v1.2.4 --no-roundtrip "$(fake fake-notpm)"
expect 0 "artifact: darwin no-embedded message passes" "$sa" --load no-embedded --no-roundtrip "$(fake fake-noembed)"
expect 1 "artifact: no-embedded expected but a TPM listed fails" "$sa" --load no-embedded --no-roundtrip "$(fake fake-tpm)"
expect 0 "artifact: stub message passes" "$sa" --load stub --no-roundtrip "$(fake fake-stub)"
expect 1 "artifact: stub expected but module loads fails" "$sa" --load stub --no-roundtrip "$(fake fake-notpm)"
expect 2 "artifact: usage (no binary)" "$sa" --load embedded
expect 2 "artifact: usage (bad load mode)" "$sa" --load nope "$(fake fake-notpm)"
expect 2 "artifact: usage (missing module file)" "$sa" --load module:"$tmp/nope.so" "$(fake fake-notpm)"
# The caller's NVOLT_/PQVOLT_/WOLFPKCS11_ variables never reach the binary.
cat >"$tmp/fakes/fake-envcheck" <<'EOF'
#!/usr/bin/env bash
if env | grep -E '^(NVOLT|PQVOLT|WOLFPKCS11)_' | grep -v '^NVOLT_CONFIG='; then echo "panic: leaked env"; exit 2; fi
case "$NVOLT_CONFIG" in */pqs*/home/.nvolt) ;; *) echo "panic: NVOLT_CONFIG=$NVOLT_CONFIG"; exit 2 ;; esac
echo "pqvolt v1"
EOF
chmod +x "$tmp/fakes/fake-envcheck"
expect 0 "artifact: caller env purged, throwaway NVOLT_CONFIG" env NVOLT_CONFIG=/real PQVOLT_CONFIG=/real WOLFPKCS11_TOKEN_PATH=/real "$sa" --no-roundtrip "$tmp/fakes/fake-envcheck"

# --- smoke-release.sh with a stub per-artifact script ------------------------------
# The stub fails when the tested binary's content is "bad".
cat >"$tmp/stub-smoke.sh" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do last=$a; done
if [ "$(cat "$last")" = bad ]; then echo "SMOKE: FAIL"; exit 1; fi
case "$*" in *module:*) echo "SMOKE-LOAD: no-TPM (C_Initialize: CKR_FUNCTION_FAILED)" ;; *) echo "SMOKE-LOAD: stub-$(basename "$last")" ;; esac
echo "SMOKE: PASS"
EOF
chmod +x "$tmp/stub-smoke.sh"
mkrel() { # DIR FILE...: download-artifact layout
	local d=$1 f
	shift
	for f in "$@"; do mkdir -p "$d/$f" && printf '%s' "$f" >"$d/$f/$f"; done
}
sr="$here/smoke-release.sh"
V=v1.0.25.2-dev.1.gabcdef0
mkrel "$tmp/rel1" pqvolt-linux-amd64 pqvolt-linux-amd64-no-pkcs11-static pqvolt-linux-amd64-tpm-static \
	wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-linux-amd64-debug.so pqvolt-linux-arm64 pqvolt-android-unsigned.apk
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" expect 0 "release: linux-amd64 all pass" "$sr" "$tmp/rel1" linux-amd64 "$V" "$tmp/out1"
n=$(find "$tmp/out1" -name '*.smoke' | wc -l | tr -d ' ')
if [ "$n" = 5 ]; then ok "release: 5 records (arm64 + apk not this target)"; else ko "release: $n records, want 5"; fi
if grep -qx 'result=pass' "$tmp/out1/wolfpkcs11-tpm-linux-amd64.so.smoke" &&
	grep -qx 'load=no-TPM (C_Initialize: CKR_FUNCTION_FAILED)' "$tmp/out1/wolfpkcs11-tpm-linux-amd64.so.smoke"; then
	ok "release: module record carries result and load outcome"
else ko "release: module record content"; fi
if grep -q 'pqvolt-linux-amd64-tpm-static' "$tmp/out1/summary.md"; then ok "release: summary lists the artifacts"; else ko "release: summary"; fi

mkrel "$tmp/rel2" pqvolt-windows-arm64.exe wolfpkcs11-tpm-windows-arm64.dll
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" expect 0 "release: windows-arm64 exe + dll" "$sr" "$tmp/rel2" windows-arm64 "$V" "$tmp/out2"
mkrel "$tmp/rel3" wolfpkcs11-tpm-linux-arm64.so
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" expect 1 "release: primary binary missing" "$sr" "$tmp/rel3" linux-arm64 "$V" "$tmp/out3"
mkdir -p "$tmp/rel4/x" && printf bad >"$tmp/rel4/x/pqvolt-darwin-arm64"
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" expect 1 "release: failing artifact" "$sr" "$tmp/rel4" darwin-arm64 "$V" "$tmp/out4"
if grep -qx 'result=fail' "$tmp/out4/pqvolt-darwin-arm64.smoke"; then ok "release: failure recorded"; else ko "release: failure record"; fi
mkrel "$tmp/rel5" pqvolt-linux-arm64
mkdir -p "$tmp/rel5/dup" && printf y >"$tmp/rel5/dup/pqvolt-linux-arm64"
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" expect 1 "release: duplicate primary" "$sr" "$tmp/rel5" linux-arm64 "$V" "$tmp/out5"
expect 2 "release: usage (unknown target)" "$sr" "$tmp/rel1" plan9-amd64 "$V" "$tmp/out6"
expect 2 "release: usage (missing args)" "$sr" "$tmp/rel1" linux-amd64

# darwin: the Secure Enclave helper pqvolt-se-<target> gets its own record (U16).
mkrel "$tmp/rel7" pqvolt-darwin-arm64 pqvolt-se-darwin-arm64 pqvolt-se-darwin-amd64
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" SMOKE_SE_HELPER="$tmp/stub-smoke.sh" expect 0 "release: darwin-arm64 pqvolt + pqvolt-se" "$sr" "$tmp/rel7" darwin-arm64 "$V" "$tmp/out7"
if [ -f "$tmp/out7/pqvolt-se-darwin-arm64.smoke" ] && [ ! -e "$tmp/out7/pqvolt-se-darwin-amd64.smoke" ] &&
	grep -qx 'load=stub-pqvolt-se-darwin-arm64' "$tmp/out7/pqvolt-se-darwin-arm64.smoke"; then
	ok "release: helper record (this target only)"
else ko "release: helper record"; fi
printf bad >"$tmp/rel7/pqvolt-se-darwin-arm64/pqvolt-se-darwin-arm64"
SMOKE_ARTIFACT="$tmp/stub-smoke.sh" SMOKE_SE_HELPER="$tmp/stub-smoke.sh" expect 1 "release: failing helper" "$sr" "$tmp/rel7" darwin-arm64 "$V" "$tmp/out8"

# --- smoke-se-helper.sh on fake helpers ---------------------------------------------
# Behaviour picked by the file name se-<mode>, written into the script (the
# smoke test runs a copy named pqvolt-se).
sse="$here/smoke-se-helper.sh"
sefake() {
	local f="$tmp/fakes/$1"
	{
		echo '#!/usr/bin/env bash'
		echo "mode=${1#se-}"
	} >"$f"
	cat >>"$f" <<'EOF2'
case "$1" in
version) [ "$mode" = badversion ] && { echo '{"version":"2"}'; exit 0; }; echo '{"version":"1"}'; exit 0 ;;
create)
	case "$mode" in
	enclave) printf 'blob' >"$3"; chmod 600 "$3"; echo '{"public_key_der_b64":"MFkw\/AB+="}'; exit 0 ;;
	noenclave) echo '{"error":"Secure Enclave is not available on this Mac"}'; exit 1 ;;
	other) echo '{"error":"create Secure Enclave key: boom"}'; exit 1 ;;
	crash) kill -SEGV $$ ;;
	hang) sleep 30 ;;
	loose) printf 'blob' >"$3"; chmod 644 "$3"; echo '{"public_key_der_b64":"MFkw"}'; exit 0 ;;
	esac ;;
*) echo '{"error":"usage: pqvolt-se create"}'; exit 1 ;;
esac
EOF2
	chmod +x "$f"
	echo "$f"
}
expect 0 "se: Secure Enclave present" "$sse" "$(sefake se-enclave)"
expect_out '^SMOKE-LOAD: secure-enclave$' "se: reports secure-enclave"
expect 0 "se: no Secure Enclave (VM runner)" "$sse" "$(sefake se-noenclave)"
expect_out '^SMOKE-LOAD: no-secure-enclave$' "se: reports no-secure-enclave"
expect 1 "se: another create error fails" "$sse" "$(sefake se-other)"
expect 1 "se: a crash fails" "$sse" "$(sefake se-crash)"
expect 1 "se: a wrong version fails" "$sse" "$(sefake se-badversion)"
# Git-bash on Windows has no POSIX modes: the 0600 check is skipped there (the helper is macOS only).
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) ;;
*) expect 1 "se: a blob not 0600 fails" "$sse" "$(sefake se-loose)" ;;
esac
SMOKE_TIMEOUT=1 expect 1 "se: a hang fails" "$sse" "$(sefake se-hang)"
expect 2 "se: usage" "$sse"

# --- check-smoke-results.sh (the gate) ----------------------------------------------
cg="$here/check-smoke-results.sh"
# rel1's linux-amd64 artifacts + rel2's windows-arm64 ones, smoke records for both.
mkdir -p "$tmp/pub" "$tmp/smk"
mkrel "$tmp/pub" pqvolt-linux-amd64 pqvolt-linux-amd64-no-pkcs11-static pqvolt-linux-amd64-tpm-static \
	wolfpkcs11-tpm-linux-amd64.so wolfpkcs11-tpm-linux-amd64-debug.so pqvolt-windows-arm64.exe \
	wolfpkcs11-tpm-windows-arm64.dll pqvolt-android-unsigned.apk pqvolt-ios.ipa
cp -R "$tmp/out1" "$tmp/smk/smoke-linux-amd64"
cp -R "$tmp/out2" "$tmp/smk/smoke-windows-arm64"
expect 0 "gate: every runnable asset passed (apps not checked)" "$cg" "$tmp/pub" "$tmp/smk"
mkrel "$tmp/pub" pqvolt-darwin-amd64
expect 1 "gate: an asset without a smoke record" "$cg" "$tmp/pub" "$tmp/smk"
expect_out '^NOT SMOKE-TESTED: pqvolt-darwin-amd64$' "gate: names the untested asset"
rm -rf "$tmp/pub/pqvolt-darwin-amd64"
mkrel "$tmp/pub" pqvolt-se-darwin-amd64
expect 1 "gate: a Secure Enclave helper without a smoke record" "$cg" "$tmp/pub" "$tmp/smk"
expect_out '^NOT SMOKE-TESTED: pqvolt-se-darwin-amd64$' "gate: names the untested helper"
rm -rf "$tmp/pub/pqvolt-se-darwin-amd64"
sed -i.bak 's/^result=pass/result=fail/' "$tmp/smk/smoke-windows-arm64/wolfpkcs11-tpm-windows-arm64.dll.smoke"
expect 1 "gate: a failed smoke record" "$cg" "$tmp/pub" "$tmp/smk"
expect_out '^SMOKE FAILED: wolfpkcs11-tpm-windows-arm64.dll' "gate: names the failed asset"
mv "$tmp/smk/smoke-windows-arm64/wolfpkcs11-tpm-windows-arm64.dll.smoke.bak" "$tmp/smk/smoke-windows-arm64/wolfpkcs11-tpm-windows-arm64.dll.smoke"
expect 0 "gate: restored record passes again" "$cg" "$tmp/pub" "$tmp/smk"
printf 'other bytes' >"$tmp/pub/pqvolt-linux-amd64/pqvolt-linux-amd64"
expect 1 "gate: record of other bytes (stale)" "$cg" "$tmp/pub" "$tmp/smk"
expect_out '^STALE RECORD: pqvolt-linux-amd64 ' "gate: names the stale asset"
printf 'pqvolt-linux-amd64' >"$tmp/pub/pqvolt-linux-amd64/pqvolt-linux-amd64"
cp "$tmp/smk/smoke-linux-amd64/pqvolt-linux-amd64.smoke" "$tmp/smk/"
expect 1 "gate: duplicate records" "$cg" "$tmp/pub" "$tmp/smk"
rm "$tmp/smk/pqvolt-linux-amd64.smoke"
mkdir -p "$tmp/apps-only"
mkrel "$tmp/apps-only" pqvolt-android-unsigned.apk
expect 1 "gate: no runnable assets at all" "$cg" "$tmp/apps-only" "$tmp/smk"
expect 2 "gate: usage (missing dir)" "$cg" "$tmp/pub" "$tmp/nope"
expect 2 "gate: usage (one arg)" "$cg" "$tmp/pub"

# --- optional: the real thing --------------------------------------------------------
if [ -n "${SMOKE_REAL_BIN:-}" ]; then
	expect 0 "real binary: full smoke test of $SMOKE_REAL_BIN" "$sa" --load "${SMOKE_REAL_LOAD:-skip}" "$SMOKE_REAL_BIN"
	expect_out '^SMOKE-ROUNDTRIP: software classical \+ hybrid' "real binary: software + hybrid round trip"
fi

echo "smoke script tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
