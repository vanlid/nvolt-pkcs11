#!/usr/bin/env bash
# check-release-assets.sh DIR VERSION
#
# Fail-closed gate of release.yml's github-release job (rc2 item 25 A).
# DIR is what actions/download-artifact wrote (one sub-folder per artifact,
# binaries/<name>/<name>) or an already flattened folder; files are found by
# name at any depth. VERSION is the release (release.yml's version output:
# the tag, or dev for the rolling dev release).
#
# Required, every channel (tag AND dev):
#   - the 6 primary PKCS#11 binaries (build variant 1):
#       pqvolt-{linux,windows,darwin}-{amd64,arm64}  (windows: .exe)
#   - the 4 standalone wolfPKCS11 TPM modules (one per TPM target):
#       wolfpkcs11-tpm-linux-{amd64,arm64}.so, wolfpkcs11-tpm-windows-{amd64,arm64}.dll
#   - the 2 macOS Secure Enclave helpers pqvolt-se-darwin-{amd64,arm64}
#     (install.sh and self-update put them next to pqvolt on macOS)
# Required on the dev release only (VERSION = dev, the same test the build
# job uses to build them; a tag drops them when it promotes the develop build):
#   - the 4 debug modules wolfpkcs11-tpm-<target>-debug.{so,dll}
#
# Every required file must exist exactly once and be non-empty. Exit 0 when
# all are present, 1 (listing every missing/empty/duplicate file) otherwise,
# 2 on usage errors. Other assets (no-pkcs11-static, tpm-static, app files)
# stay best effort and are not checked here.
set -euo pipefail

if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 DIR VERSION" >&2
  exit 2
fi
dir=$1
version=$2
if [ ! -d "$dir" ]; then
  echo "check-release-assets: $dir is not a directory" >&2
  exit 2
fi

required=(
  pqvolt-linux-amd64
  pqvolt-linux-arm64
  pqvolt-windows-amd64.exe
  pqvolt-windows-arm64.exe
  pqvolt-darwin-amd64
  pqvolt-darwin-arm64
  pqvolt-se-darwin-amd64
  pqvolt-se-darwin-arm64
  wolfpkcs11-tpm-linux-amd64.so
  wolfpkcs11-tpm-linux-arm64.so
  wolfpkcs11-tpm-windows-amd64.dll
  wolfpkcs11-tpm-windows-arm64.dll
)
channel=tag
case "$version" in
  dev)
    channel=dev
    required+=(
      wolfpkcs11-tpm-linux-amd64-debug.so
      wolfpkcs11-tpm-linux-arm64-debug.so
      wolfpkcs11-tpm-windows-amd64-debug.dll
      wolfpkcs11-tpm-windows-arm64-debug.dll
    )
    ;;
esac

missing=0
for name in "${required[@]}"; do
  matches=()
  while IFS= read -r -d '' f; do
    matches+=("$f")
  done < <(find "$dir" -type f -name "$name" -print0)
  if [ "${#matches[@]}" -eq 0 ]; then
    echo "MISSING: $name"
    missing=$((missing + 1))
  elif [ "${#matches[@]}" -gt 1 ]; then
    echo "DUPLICATE: $name (${#matches[@]} copies)"
    missing=$((missing + 1))
  elif [ ! -s "${matches[0]}" ]; then
    echo "EMPTY: $name"
    missing=$((missing + 1))
  else
    echo "ok: $name"
  fi
done

if [ "$missing" -ne 0 ]; then
  echo "check-release-assets: $missing of ${#required[@]} required $channel-channel assets missing for $version; refusing to publish" >&2
  exit 1
fi
echo "check-release-assets: all ${#required[@]} required $channel-channel assets present for $version"
