#!/usr/bin/env bash
# Signs release.json with the release key. Runs ONLY inside
# `pqvolt run -p $RELEASE_KEY_PROJECT` (signer.sh release_json_main), which puts
# the key, base64, into $RELEASE_SIGNING_KEY for this process and nothing else.
# The key is written to a 0600 file on the /work tmpfs for the two pqvolt calls
# and removed on exit. Usage: release-sign.sh <tag> <release-unsigned.json> <out release.json> [<signed apk>]
# Exit: 0 signed and verified, 10 sign refused, 11 signature does not verify,
# 20 the key is not in the environment.
set -euo pipefail
tag=$1 from=$2 out=$3 apk=${4:-}
[ -n "${RELEASE_SIGNING_KEY:-}" ] || exit 20
k=$(mktemp "${TMPDIR:-/work/tmp}/release-key.XXXXXX")
trap 'rm -f "$k"' EXIT
printf %s "$RELEASE_SIGNING_KEY" | base64 -d >"$k"
unset RELEASE_SIGNING_KEY
add=()
if [ -n "$apk" ]; then add=(--add "$apk"); fi
pqvolt release-key sign --key "$k" --release "$tag" --from "$from" ${add[@]+"${add[@]}"} "$out" >/dev/null || exit 10
pqvolt release-key verify --key "$k" "$out" >/dev/null || exit 11
