#!/usr/bin/env bash
# Regenerates fake-unsigned.apk: a minimal, resource-less, UNSIGNED APK (binary
# manifest only, package dev.vanlid.pqvolt.signertest, minSdk 33) used by the
# signer tests. Run on a machine with the Android SDK (ANDROID_HOME); the output
# is committed so the tests need no SDK beyond apksigner/zipalign.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
: "${ANDROID_HOME:?set ANDROID_HOME}"
bt=$ANDROID_HOME/build-tools/36.0.0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="dev.vanlid.pqvolt.signertest" android:versionCode="1" android:versionName="0.0.1">
  <uses-sdk android:minSdkVersion="33" android:targetSdkVersion="36"/>
  <application android:hasCode="false" android:label="signer test"/>
</manifest>
XML
"$bt/aapt2" link --manifest "$tmp/AndroidManifest.xml" -I "$ANDROID_HOME/platforms/android-36/android.jar" -o "$tmp/out.apk"
cp "$tmp/out.apk" fake-unsigned.apk
echo "wrote $(pwd)/fake-unsigned.apk"
