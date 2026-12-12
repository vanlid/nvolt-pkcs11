#!/usr/bin/env bash
# promote-fetch.sh RUN_ID DIR COMMIT
#
# Build once, promote (release.yml, tag runs): fetch the CLI binaries and TPM
# modules that the develop run RUN_ID built for COMMIT into DIR (one folder
# per artifact, DIR/<name>/<name>, as actions/download-artifact lays them
# out) and verify every file before anything uses it. Fail closed: exit 1
# when anything is off.
#
#   - the run must be release.yml, on develop, at COMMIT, and successful;
#   - only CLI binaries (pqvolt-<os>-<arch>[-variant][.exe]), the macOS
#     Secure Enclave helpers (pqvolt-se-darwin-<arch>) and TPM modules
#     (wolfpkcs11-tpm-<os>-<arch>.<so|dll>) are taken; the dev-only -debug
#     modules are dropped; anything else in the run is refused;
#   - each file: `gh attestation verify` against $ATTEST_REPO's
#     .github/workflows/release.yml on refs/heads/develop at COMMIT, on a
#     GitHub-hosted runner, and the file's own sha256 must be a subject of
#     the verified attestation; then the same exact-match check on gh's JSON
#     as the signer (L2 of the rc1 review: gh's --signer-workflow is a regex
#     prefix): every attestation names refs/heads/develop, this repo,
#     exactly .github/workflows/release.yml@refs/heads/develop, COMMIT and a
#     GitHub-hosted runner.
#
# Env: ATTEST_REPO (owner/name), GH_TOKEN (actions: read). Needs gh and jq.
# Exit 0 ok, 1 refused/error, 2 usage. Bash 3.2 compatible.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 3 ] || [ -z "$1" ] || [ -z "$2" ] || [ -z "$3" ]; then
  echo "usage: $0 RUN_ID DIR COMMIT" >&2
  exit 2
fi
run=$1
dir=$2
commit=$3
repo=${ATTEST_REPO:?ATTEST_REPO is not set}
die() { echo "promote-fetch: $*" >&2; exit 1; }

[[ $run =~ ^[0-9]+$ ]] || die "run id '$run' is not a number"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "commit '$commit' is not a full 40-hex commit"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

info=$(gh api "repos/$repo/actions/runs/$run") || die "cannot read run $run of $repo"
[ "$(jq -r .head_sha <<<"$info")" = "$commit" ] || die "run $run is not at $commit"
[ "$(jq -r .head_branch <<<"$info")" = develop ] || die "run $run is not on develop"
[ "$(jq -r .conclusion <<<"$info")" = success ] || die "run $run did not succeed"
[ "$(jq -r .path <<<"$info")" = .github/workflows/release.yml ] || die "run $run is not .github/workflows/release.yml"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/promote-fetch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
gh run download "$run" -R "$repo" -p 'pqvolt-*' -p 'wolfpkcs11-*' -D "$tmp/dl" ||
  die "downloading the artifacts of run $run failed"

mkdir -p "$dir"
n=0
for d in "$tmp/dl"/*; do
  [ -d "$d" ] || die "unexpected file $(basename "$d") in the download"
  name=$(basename "$d")
  case "$name" in
    wolfpkcs11-tpm-*-debug.*) continue ;; # dev release only
  esac
  if [[ ! $name =~ ^pqvolt-(linux|darwin|windows)-(amd64|arm64)(-no-pkcs11-static|-tpm-static)?(\.exe)?$ ]] &&
    [[ ! $name =~ ^pqvolt-se-darwin-(amd64|arm64)$ ]] &&
    [[ ! $name =~ ^wolfpkcs11-tpm-(linux|windows)-(amd64|arm64)\.(so|dll)$ ]]; then
    die "run $run has an artifact $name that a release does not promote"
  fi
  [ -f "$d/$name" ] || die "artifact $name does not hold the file $name"
  [ "$(find "$d" -mindepth 1 | wc -l | tr -d ' ')" = 1 ] || die "artifact $name holds more than $name"
  [ ! -e "$dir/$name" ] || die "$dir/$name already exists"
  sum=$(sha256 "$d/$name")
  if ! gh attestation verify "$d/$name" -R "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/develop --source-digest "$commit" \
    --deny-self-hosted-runners --format json >"$tmp/v.json" 2>"$tmp/v.err"; then
    cat "$tmp/v.err" >&2
    die "$name: no valid attestation by the develop build of $commit"
  fi
  jq -e --arg s "$sum" '[.[].verificationResult.statement.subject[]? | select(.digest.sha256 == $s)] | length > 0' \
    "$tmp/v.json" >/dev/null || die "$name: sha256 $sum is not the subject of its attestation"
  jq -e --arg ref refs/heads/develop --arg repo "https://github.com/$repo" \
    --arg wf "https://github.com/$repo/.github/workflows/release.yml@refs/heads/develop" --arg commit "$commit" '
    length > 0 and all(.[]; .verificationResult.signature.certificate as $c |
      $c.sourceRepositoryRef == $ref and $c.sourceRepositoryURI == $repo and
      $c.buildSignerURI == $wf and $c.sourceRepositoryDigest == $commit and
      $c.runnerEnvironment == "github-hosted")' "$tmp/v.json" >/dev/null ||
    die "$name: its attestation does not name exactly $repo/.github/workflows/release.yml@refs/heads/develop at $commit on a GitHub-hosted runner"
  mkdir -p "$dir/$name"
  cp "$d/$name" "$dir/$name/$name"
  echo "ok: $name sha256 $sum (develop run $run, attested)"
  n=$((n + 1))
done
[ "$n" -gt 0 ] || die "run $run has no CLI binaries or TPM modules"
echo "promote-fetch: $n files of develop run $run verified for $commit"
