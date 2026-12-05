#!/usr/bin/env bash
# sign-apk.sh <unsigned.apk> <signed.apk>
# Runs ONLY under `pqvolt run -p nvolt-android-signing` (started by signer.sh),
# with the same keystore handling as scripts/android-release.sh: the PKCS#12
# keystore from ANDROID_KEYSTORE_B64 is written to a 0600 temp file on the /work
# tmpfs and removed on exit; passwords go via environment, never on a command line.
# Scheme flags reproduce what the Gradle release build produces today
# (v2 only: minSdk 33 makes v1 pointless, AGP leaves v3/v4 off), and
# zipalign -P 16 keeps the 16 KB .so page alignment of AGP's output.
set -euo pipefail
in=$1 out=$2
: "${ANDROID_KEYSTORE_B64:?not set: is this machine granted the signing project?}"
: "${ANDROID_KEYSTORE_PASSWORD:?not set in the signing project}"
umask 077
dir=$(mktemp -d "${WORK_DIR:-/work}/ks.XXXXXX")
trap 'rm -rf "$dir"' EXIT
base64 -d <<<"$ANDROID_KEYSTORE_B64" > "$dir/release.p12"
zipalign -f -P 16 4 "$in" "$dir/aligned.apk"
apksigner sign \
  --ks "$dir/release.p12" --ks-type PKCS12 \
  --ks-key-alias "${ANDROID_KEY_ALIAS:-nvolt}" \
  --ks-pass env:ANDROID_KEYSTORE_PASSWORD --key-pass env:ANDROID_KEYSTORE_PASSWORD \
  --v1-signing-enabled false --v2-signing-enabled true \
  --v3-signing-enabled false --v4-signing-enabled false \
  --out "$out" "$dir/aligned.apk"
