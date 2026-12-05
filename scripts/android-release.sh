#!/usr/bin/env bash
# Builds the signed release APK with the key from nvolt project `nvolt-android-signing`
# and refuses to output an APK signed with anything else.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
EXPECTED_CERT=c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a
OUT=${OUT:-$HOME/dev/work/out}
# rc2 renamed the app to pqvolt; APK_NAME=nvolt-android.apk restores the rc1 file name.
APK_NAME=${APK_NAME:-pqvolt-android.apk}
: "${ANDROID_HOME:?set ANDROID_HOME (see ~/.zprofile)}"

pqvolt run -q -p nvolt-android-signing -- bash -c '
  set -euo pipefail
  umask 077
  dir=$(mktemp -d); trap "rm -rf \"$dir\"" EXIT
  base64 -d <<<"$ANDROID_KEYSTORE_B64" > "$dir/release.p12"
  export NVOLT_KEYSTORE_FILE="$dir/release.p12"
  cd mobile/android && ./gradlew --no-daemon -q assembleRelease
'

apk=mobile/android/app/build/outputs/apk/release/app-release.apk
apksigner=$(find "$ANDROID_HOME/build-tools" -name apksigner -type f | sort | tail -1)
got=$("$apksigner" verify --print-certs "$apk" | awk '/Signer #1 certificate SHA-256 digest/{print $NF}')
if [ "$got" != "$EXPECTED_CERT" ]; then
  echo "refusing: APK signed with unexpected certificate $got" >&2
  exit 1
fi
mkdir -p "$OUT"
cp "$apk" "$OUT/$APK_NAME"
echo "signed APK (cert C5:B2:C9:63:…): $OUT/$APK_NAME"
