#!/usr/bin/env bash
# refuse-run-binaries.sh RUN_ID
#
# Build once, promote (release.yml, tag runs; M1 of the rc1 review): a tag run
# builds only the apps. Its CLI binaries and TPM modules come from the develop
# run (promote-fetch.sh), and the jobs download only the app artifacts by
# exact name. A CLI binary or module that any job of THIS run uploaded (a
# compromised dependency in the app build, say) must never be published, so
# its mere presence fails the job: exit 1 when run RUN_ID has an artifact
# named like a CLI binary (pqvolt-<os>-..., nvolt-<os>-...), the Secure
# Enclave helper (pqvolt-se-...) or a module (wolfpkcs11-...).
#
# Env: ATTEST_REPO (owner/name), GH_TOKEN (actions: read). Needs gh.
# Exit 0 ok, 1 refused/error, 2 usage. Bash 3.2 compatible.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 RUN_ID" >&2
  exit 2
fi
run=$1
repo=${ATTEST_REPO:?ATTEST_REPO is not set}
die() { echo "refuse-run-binaries: $*" >&2; exit 1; }
[[ $run =~ ^[0-9]+$ ]] || die "run id '$run' is not a number"

names=$(gh api --paginate "repos/$repo/actions/runs/$run/artifacts?per_page=100" --jq '.artifacts[].name') ||
  die "cannot list the artifacts of run $run"
bad=""
while IFS= read -r n; do
  [ -n "$n" ] || continue
  if [[ $n =~ ^(pqvolt|nvolt)-(linux|darwin|windows)- ]] || [[ $n =~ ^pqvolt-se- ]] || [[ $n =~ ^wolfpkcs11- ]]; then
    bad="$bad $n"
  fi
done <<EON
$names
EON
[ -z "$bad" ] || die "this tag run has CLI binary or module artifacts it must not build:$bad (a tag publishes only the develop build)"
echo "refuse-run-binaries: run $run has no CLI binary or module artifacts"
