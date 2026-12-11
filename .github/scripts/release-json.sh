#!/usr/bin/env bash
# release-json.sh UPLOAD_DIR VERSION [COMMIT]
#
# Writes UPLOAD_DIR/release.json from UPLOAD_DIR/SHA256SUMS (built by
# release-files.sh): the release's version, channel and family, and every
# published file with its kind, platform/variant and sha256. It is the one
# answer to "what would self-update pull" (ledger, rc3 item 1): `pqvolt
# self-update` (internal/selfupdate) reads it, the apps will too.
#
# Used by TWO jobs of release.yml, like release-files.sh: attest attests
# UPLOAD_DIR/release.json, github-release builds it again and refuses to
# publish when its digest differs from the attested one. So the output must be
# deterministic: no timestamps, entries in SHA256SUMS order (C-sorted).
# release.json is NOT listed in SHA256SUMS (it is made from it); it has its own
# attestation.
#
# Channel and family from VERSION (the same rules the publish step uses):
#   v<N>(.<N>)*-dev.<commits>.g<sha>  channel dev,    family dev
#   v<N>(.<N>)*-rc<M>                 channel rc,     family release
#   v<N>(.<N>)*-p11 or no suffix      channel stable, family release
# Any other suffix is refused (fail closed: the attest job fails).
#
# Asset kinds (name -> kind/platform/variant):
#   pqvolt-<os>-<arch>[.exe]                    cli        <os>-<arch>  plain
#   pqvolt-linux-<arch>-no-pkcs11-static        cli        linux-<arch> no-pkcs11-static
#   pqvolt-linux-<arch>-tpm-static              cli        linux-<arch> tpm-static
#   nvolt-windows-<arch>.exe                    cli-alias  windows-<arch> plain
#   wolfpkcs11-tpm-<os>-<arch>[-debug].<ext>    module     <os>-<arch>  tpm | tpm-debug
#   pqvolt-android-unsigned.apk                 app        android      unsigned
#   pqvolt-android.apk                          app        android      signed
#   pqvolt-ios.ipa                              app        ios          unsigned
#   install.sh                                  installer
#   anything else                               file
# File names must match [A-Za-z0-9._+-]+ (no JSON escaping needed; anything
# else is refused). Exit 0 ok, 1 error, 2 usage. Bash 3.2 compatible.
set -euo pipefail
export LC_ALL=C

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 UPLOAD_DIR VERSION [COMMIT]" >&2
  exit 2
fi
up=$1
version=$2
commit=${3:-}
die() { echo "release-json: $*" >&2; exit 1; }

[ -f "$up/SHA256SUMS" ] || die "$up/SHA256SUMS not found"
[ ! -e "$up/release.json" ] || die "$up/release.json already exists"

num='[0-9]+(\.[0-9]+)*'
if [[ $version =~ ^v${num}-dev\.[0-9]+\.g[0-9a-f]+$ ]]; then
  channel=dev family=dev
elif [[ $version =~ ^v${num}-rc[0-9]+$ ]]; then
  channel=rc family=release
elif [[ $version =~ ^v${num}(-p11)?$ ]]; then
  channel=stable family=release
else
  die "version '$version' is not v<N>[.<N>...] with -dev.<n>.g<sha>, -rc<N>, -p11 or no suffix"
fi
if [ -n "$commit" ] && [[ ! $commit =~ ^[0-9a-f]{7,40}$ ]]; then
  die "commit '$commit' is not a hex git object name"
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
  elif [ "$name" = pqvolt-android-unsigned.apk ]; then
    kind=app platform=android variant=unsigned
  elif [ "$name" = pqvolt-android.apk ]; then
    kind=app platform=android variant=signed
  elif [ "$name" = pqvolt-ios.ipa ]; then
    kind=app platform=ios variant=unsigned
  elif [ "$name" = install.sh ]; then
    kind=installer
  fi
  e="{\"name\": \"$name\", \"kind\": \"$kind\""
  if [ -n "$platform" ]; then
    e="$e, \"platform\": \"$platform\", \"variant\": \"$variant\""
  fi
  entries+=("$e, \"sha256\": \"$sha\"}")
done <"$up/SHA256SUMS"
[ "${#entries[@]}" -gt 0 ] || die "$up/SHA256SUMS is empty"

tmp="$up/.release.json.tmp"
{
  echo "{"
  echo "  \"schema\": 1,"
  echo "  \"version\": \"$version\","
  echo "  \"channel\": \"$channel\","
  echo "  \"family\": \"$family\","
  if [ -n "$commit" ]; then
    echo "  \"commit\": \"$commit\","
  fi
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
