#!/usr/bin/env bash
# wolf-pins.sh VERSIONS_ENV WOLFSSL_TAG WOLFTPM_TAG WOLFPKCS11_TAG
#
# Rewrites build/pkcs11/versions.env for a wolf pin bump (track-releases.yml,
# wolf-track job): each component's tag AND the commit it points to (M2 of
# the rc1 review; build-module.sh refuses a clone whose HEAD is another
# commit), and FORK_BUILD + 1 (a pin bump is a release-worthy fork change).
#   - a tag that does not change keeps its pinned commit;
#   - a new tag's commit comes from `git ls-remote` of the upstream repo (an
#     annotated tag: the commit it peels to); exactly one 40-hex commit or
#     the script fails and nothing is written.
# Tags must look like tags ([A-Za-z0-9][A-Za-z0-9._-]{0,63}: the API result
# is untrusted input, and this file feeds a build script).
# WOLF_GIT_BASE overrides https://github.com/wolfSSL (fixture tests).
# Exit 0 ok, 1 error, 2 usage. Bash 3.2 compatible.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 4 ]; then
  echo "usage: $0 VERSIONS_ENV WOLFSSL_TAG WOLFTPM_TAG WOLFPKCS11_TAG" >&2
  exit 2
fi
env_file=$1
die() { echo "wolf-pins: $*" >&2; exit 1; }
[ -f "$env_file" ] || die "$env_file not found"
base=${WOLF_GIT_BASE:-https://github.com/wolfSSL}

# The current pins (sourced in a function so nothing else leaks in).
WOLFSSL_TAG="" WOLFSSL_COMMIT="" WOLFTPM_TAG="" WOLFTPM_COMMIT="" WOLFPKCS11_TAG="" WOLFPKCS11_COMMIT="" FORK_BUILD=""
# shellcheck source=/dev/null
source "$env_file"
[[ ${FORK_BUILD:-} =~ ^[0-9]+$ ]] || die "FORK_BUILD '${FORK_BUILD:-}' in $env_file is not a number"

# commit_of NAME REPO OLD_TAG OLD_COMMIT NEW_TAG: prints the commit to pin.
commit_of() {
  local name=$1 repo=$2 old_tag=$3 old_commit=$4 tag=$5 refs peeled plain
  [[ $tag =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "$name: '$tag' does not look like a tag"
  if [ "$tag" = "$old_tag" ]; then
    [[ $old_commit =~ ^[0-9a-f]{40}$ ]] || die "$name: $env_file pins no commit for $old_tag"
    echo "$old_commit"
    return
  fi
  refs=$(git ls-remote "$base/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}") || die "$name: git ls-remote $base/$repo.git failed"
  peeled=$(awk -v r="refs/tags/$tag^{}" '$2 == r {print $1}' <<<"$refs")
  plain=$(awk -v r="refs/tags/$tag" '$2 == r {print $1}' <<<"$refs")
  local c=${peeled:-$plain}
  [[ $c =~ ^[0-9a-f]{40}$ ]] || die "$name: tag $tag not found (or not one commit) in $base/$repo.git"
  echo "$c"
}

ssl=$(commit_of wolfSSL wolfssl "$WOLFSSL_TAG" "$WOLFSSL_COMMIT" "$2")
tpm=$(commit_of wolfTPM wolfTPM "$WOLFTPM_TAG" "$WOLFTPM_COMMIT" "$3")
p11=$(commit_of wolfPKCS11 wolfPKCS11 "$WOLFPKCS11_TAG" "$WOLFPKCS11_COMMIT" "$4")
fb=$((FORK_BUILD + 1))

tmp="$env_file.tmp"
{
  echo "# Pinned upstream versions for the wolfSSL / wolfTPM / wolfPKCS11 build"
  echo "# (bump deliberately; these are the tested set)."
  echo "#"
  echo "# Sourced by build/pkcs11/build-module.sh. Kept as a standalone file so a"
  echo "# version bump is a one-line change here instead of an edit to the script,"
  echo "# and so .github/workflows/track-releases.yml can detect + PR bumps"
  echo "# automatically. Each tag is pinned by its commit too (M2 of the rc1 review;"
  echo "# build-module.sh refuses a clone whose HEAD is another commit). Tag and"
  echo "# commit change together: .github/scripts/wolf-pins.sh writes both (it"
  echo "# resolves the commit with git ls-remote)."
  printf 'WOLFSSL_TAG=%s\nWOLFSSL_COMMIT=%s\n' "$2" "$ssl"
  printf 'WOLFTPM_TAG=%s\nWOLFTPM_COMMIT=%s\n' "$3" "$tpm"
  printf 'WOLFPKCS11_TAG=%s\nWOLFPKCS11_COMMIT=%s\n' "$4" "$p11"
  echo ""
  echo "# FORK_BUILD (N) is the fork's build number on the CURRENT upstream base, used by"
  echo "# the release version scheme v<upstream X.Y.Z>.<N>-<channel> (see"
  echo "# .github/workflows/release.yml). Bump it for each release-worthy fork change"
  echo "# (the wolf-track job bumps it automatically when it bumps a wolf pin above);"
  echo "# reset to 1 when rebasing onto a new upstream X.Y.Z."
  printf 'FORK_BUILD=%s\n' "$fb"
} >"$tmp"
mv "$tmp" "$env_file"
echo "wolf-pins: wolfSSL $2 ($ssl), wolfTPM $3 ($tpm), wolfPKCS11 $4 ($p11), FORK_BUILD $FORK_BUILD -> $fb"
