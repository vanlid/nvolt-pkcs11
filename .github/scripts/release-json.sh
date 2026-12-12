#!/usr/bin/env bash
# release-json.sh UPLOAD_DIR RELEASE BASE BUILD COMMIT
#
# Writes UPLOAD_DIR/release.json (schema 2) from UPLOAD_DIR/SHA256SUMS (built
# by release-files.sh): which release it is, the build its binaries are, and
# every published file with its kind, platform/variant, sha256 and size (of
# the file in UPLOAD_DIR). It is the one answer to "what would self-update
# pull": `pqvolt self-update` and the apps read it through pkg/core/release,
# whose Manifest.Marshal writes this exact layout (the signer uses it to add
# the signed APK; tested against the golden file).
#
# Signing (user ruling 3): clients only trust release.json together with
# release.json.sig. On the dev release release.yml signs it with the dev key.
# On a tag release.yml publishes it as release-unsigned.json (attested); the
# signer (deploy/signer) adds pqvolt-android.apk to it once signed, publishes
# that as release.json and signs it with the release key.
#
# Build once, promote (user ruling 2026-12-11): binaries carry no channel.
# BASE (1.0.25.3), BUILD (commit count of the built commit) and COMMIT (full
# 40-hex) are the build identity stamped into the binaries; an rc or stable
# release re-publishes the develop build of the same commit, so its
# release.json names the same build. RELEASE is the release's tag:
#   dev                     channel dev     (the rolling dev release)
#   v<BASE>-rc<M>           channel rc
#   v<BASE> or v<BASE>-p11  channel stable
# A tag whose base is not BASE, or any other tag, is refused (fail closed: the
# job fails).
#
# Used by TWO jobs of release.yml, like release-files.sh: attest attests
# UPLOAD_DIR/release.json, github-release builds it again and refuses to
# publish when its digest differs from the attested one. So the output must be
# deterministic: no timestamps, entries in SHA256SUMS order (C-sorted).
# release.json is NOT listed in SHA256SUMS (it is made from it); it has its own
# attestation.
#
# Asset kinds (name -> kind/platform/variant):
#   pqvolt-<os>-<arch>[.exe]                    cli        <os>-<arch>  plain
#   pqvolt-linux-<arch>-no-pkcs11-static        cli        linux-<arch> no-pkcs11-static
#   pqvolt-linux-<arch>-tpm-static              cli        linux-<arch> tpm-static
#   nvolt-windows-<arch>.exe                    cli-alias  windows-<arch> plain
#   wolfpkcs11-tpm-<os>-<arch>[-debug].<ext>    module     <os>-<arch>  tpm | tpm-debug
#   pqvolt-se-darwin-<arch>                     helper     darwin-<arch> se
#   pqvolt-android-unsigned.apk                 app        android      unsigned
#   pqvolt-android.apk                          app        android      signed
#   pqvolt-ios.ipa                              app        ios          unsigned
#   install.sh                                  installer
#   anything else                               file
# File names must match [A-Za-z0-9._+-]+ (no JSON escaping needed; anything
# else is refused). Exit 0 ok, 1 error, 2 usage. Bash 3.2 compatible.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 5 ] || [ -z "$1" ]; then
  echo "usage: $0 UPLOAD_DIR RELEASE BASE BUILD COMMIT" >&2
  exit 2
fi
up=$1
release=$2
base=$3
build=$4
commit=$5
die() { echo "release-json: $*" >&2; exit 1; }

[ -f "$up/SHA256SUMS" ] || die "$up/SHA256SUMS not found"
[ ! -e "$up/release.json" ] || die "$up/release.json already exists"

[[ $base =~ ^[0-9]+(\.[0-9]+)*$ ]] || die "base '$base' is not <N>[.<N>...]"
[[ $build =~ ^[1-9][0-9]{0,8}$ ]] || die "build '$build' is not a positive number"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "commit '$commit' is not a full 40-hex commit"
if [ "$release" = dev ]; then
  channel=dev
elif [ "$release" = "v$base" ] || [ "$release" = "v$base-p11" ]; then
  channel=stable
elif [[ $release =~ ^v(.*)-rc[1-9][0-9]*$ ]] && [ "${BASH_REMATCH[1]}" = "$base" ]; then
  channel=rc
else
  die "release '$release' is not dev, v$base, v$base-p11 or v$base-rc<M>"
fi

entries=()
while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || continue
  if [[ ! $line =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9._+-]+)$ ]]; then
    die "SHA256SUMS line not '<sha256>  <name>' with a plain file name: $line"
  fi
  sha=${BASH_REMATCH[1]}
  name=${BASH_REMATCH[2]}
  kind=file platform="" variant=""
  if [[ $name =~ ^pqvolt-(linux|darwin|windows)-(amd64|arm64)(\.exe)?$ ]]; then
    kind=cli platform=${BASH_REMATCH[1]}-${BASH_REMATCH[2]} variant=plain
  elif [[ $name =~ ^pqvolt-(linux)-(amd64|arm64)-(no-pkcs11-static|tpm-static)$ ]]; then
    kind=cli platform=${BASH_REMATCH[1]}-${BASH_REMATCH[2]} variant=${BASH_REMATCH[3]}
  elif [[ $name =~ ^nvolt-windows-(amd64|arm64)\.exe$ ]]; then
    kind=cli-alias platform=windows-${BASH_REMATCH[1]} variant=plain
  elif [[ $name =~ ^wolfpkcs11-tpm-(linux|windows)-(amd64|arm64)(-debug)?\.(so|dll)$ ]]; then
    kind=module platform=${BASH_REMATCH[1]}-${BASH_REMATCH[2]} variant=tpm${BASH_REMATCH[3]}
  elif [[ $name =~ ^pqvolt-se-(darwin)-(amd64|arm64)$ ]]; then
    kind=helper platform=${BASH_REMATCH[1]}-${BASH_REMATCH[2]} variant=se
  elif [ "$name" = pqvolt-android-unsigned.apk ]; then
    kind=app platform=android variant=unsigned
  elif [ "$name" = pqvolt-android.apk ]; then
    kind=app platform=android variant=signed
  elif [ "$name" = pqvolt-ios.ipa ]; then
    kind=app platform=ios variant=unsigned
  elif [ "$name" = install.sh ]; then
    kind=installer
  fi
  [ -f "$up/$name" ] || die "$name is in SHA256SUMS but not in $up"
  size=$(wc -c <"$up/$name" | tr -d ' ')
  [ "$size" -gt 0 ] || die "$name is empty"
  e="{\"name\": \"$name\", \"kind\": \"$kind\""
  if [ -n "$platform" ]; then
    e="$e, \"platform\": \"$platform\", \"variant\": \"$variant\""
  fi
  entries+=("$e, \"sha256\": \"$sha\", \"size\": $size}")
done <"$up/SHA256SUMS"
[ "${#entries[@]}" -gt 0 ] || die "$up/SHA256SUMS is empty"

tmp="$up/.release.json.tmp"
{
  echo "{"
  echo "  \"schema\": 2,"
  echo "  \"release\": \"$release\","
  echo "  \"channel\": \"$channel\","
  echo "  \"base\": \"$base\","
  echo "  \"build\": $build,"
  echo "  \"commit\": \"$commit\","
  echo "  \"assets\": ["
  last=$((${#entries[@]} - 1))
  i=0
  for e in "${entries[@]}"; do
    if [ "$i" -lt "$last" ]; then echo "    $e,"; else echo "    $e"; fi
    i=$((i + 1))
  done
  echo "  ]"
  echo "}"
} >"$tmp"
mv "$tmp" "$up/release.json"
