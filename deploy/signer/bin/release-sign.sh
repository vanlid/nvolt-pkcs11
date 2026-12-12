#!/usr/bin/env bash
# Signs release.json with a signing key from the vault: the release key (tags) or
# the dev key (the rolling dev release). Runs ONLY inside
# `pqvolt run -p <the key's vault project>` (signer.sh release_json_main), which
# puts the key, base64, into the variable named by the first argument
# (RELEASE_SIGNING_KEY or DEV_SIGNING_KEY) for this process and nothing else.
# The key is written to a 0600 file on the /work tmpfs for the two pqvolt calls
# and removed on exit. Usage:
#   release-sign.sh <key variable> <tag> <release-unsigned.json> <out release.json> [<signed apk>]
# Exit: 0 signed and verified, 10 sign refused, 11 signature does not verify,
# 20 the key is not in the environment (or an unknown variable name).
set -euo pipefail
var=$1 tag=$2 from=$3 out=$4 apk=${5:-}
case $var in RELEASE_SIGNING_KEY | DEV_SIGNING_KEY) ;; *) exit 20 ;; esac
[ -n "${!var:-}" ] || exit 20
k=$(mktemp "${TMPDIR:-/work/tmp}/release-key.XXXXXX")
trap 'rm -f "$k"' EXIT
printf %s "${!var}" | base64 -d >"$k"
unset RELEASE_SIGNING_KEY DEV_SIGNING_KEY
add=()
if [ -n "$apk" ]; then add=(--add "$apk"); fi
pqvolt release-key sign --key "$k" --release "$tag" --from "$from" ${add[@]+"${add[@]}"} "$out" >/dev/null || exit 10
pqvolt release-key verify --key "$k" "$out" >/dev/null || exit 11
