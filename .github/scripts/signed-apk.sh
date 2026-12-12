#!/usr/bin/env bash
# signed-apk.sh: release.yml's attest-signed-apk job (25.3 item "attest the
# signed APK", ledger 2026-12-10). The pqvolt-signer on the Mac (deploy/signer)
# signs the release's attested pqvolt-android-unsigned.apk, uploads
# pqvolt-android.apk and adds it to SHA256SUMS. This job, on a GitHub-hosted
# runner and WITHOUT any key, checks that result and attests it. The
# attestation means: the tag's release workflow confirmed that the signed APK
# holds exactly the GitHub-built (attested) APK and is signed with our
# certificate. It does NOT mean GitHub signed it.
#
#   signed-apk.sh wait TAG DIR
#       Wait until the release TAG has pqvolt-android.apk AND its SHA256SUMS
#       lists it, then download pqvolt-android-unsigned.apk,
#       pqvolt-android.apk and SHA256SUMS into DIR. Gives up after
#       WAIT_SECONDS (default 900 = 15 min), polling every WAIT_INTERVAL s.
#   signed-apk.sh verify-unsigned TAG DIR
#       gh attestation verify of DIR/pqvolt-android-unsigned.apk: built by
#       REPO's release.yml from refs/tags/TAG on a GitHub-hosted runner (the
#       signer's check, same flags and the same JSON double check).
#   signed-apk.sh check DIR
#       The rest of the signer's checks on the downloaded files, plus:
#         - SHA256SUMS lists both APKs with their real sha256
#         - SHA256SUMS without the pqvolt-android.apk line is byte-identical to
#           the SHA256SUMS the attest job attested (ATTESTED_SUMS = its sha256):
#           the signer changed nothing else
#         - the signed APK holds exactly the unsigned APK's entries (CRC-32 +
#           size per entry, JAR signature files aside)
#         - exactly one signer, certificate SHA-256 = EXPECTED_CERT
#
# Env: REPO (owner/name), GH_TOKEN (wait, verify-unsigned), ATTESTED_SUMS,
# EXPECTED_CERT, APKSIGNER (path to apksigner; default apksigner) for check.
# Exit 0 ok, 1 refused / timed out, 2 usage. Messages for refusals are
# ::error:: lines (GitHub annotations).
#
# KEEP IN SYNC with deploy/signer/bin/signer.sh: cert_of, apk_content and
# same_content below are copies of the signer's functions (the fixture test
# .github/scripts/test-signed-apk.sh fails when they differ). The signer's
# trust model is unchanged by this job: it never signs, never holds a key.
set -euo pipefail

UNSIGNED=pqvolt-android-unsigned.apk
SIGNED=pqvolt-android.apk
SUMS=SHA256SUMS
WORKFLOW=.github/workflows/release.yml
APKSIGNER=${APKSIGNER:-apksigner}

refuse() { echo "::error title=attest-signed-apk::$*" >&2; exit 1; }

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

# apksigner wrapper so cert_of stays a verbatim copy of the signer's.
apksigner() { command "$APKSIGNER" "$@"; }

# --- copied from deploy/signer/bin/signer.sh (keep identical) ---------------
# The certificate check from scripts/android-release.sh, plus: exactly one signer.
cert_of() {
  local out
  out=$(apksigner verify --print-certs "$1") || return 1
  [ "$(grep -c 'certificate SHA-256 digest' <<<"$out")" -eq 1 ] || { echo "multiple-signers"; return 0; }
  awk '/Signer #1 certificate SHA-256 digest/{print $NF}' <<<"$out"
}

# apk_content <apk>: the APK's entries as "crc32 length name" lines, sorted,
# without the JAR-signature files (apksigner v1 adds them; v2/v3 add nothing).
# zipalign and signing never change an entry's CRC or length, so a signed APK
# made from an unsigned one has the same content lines.
apk_content() {
  unzip -lv "$1" | awk '
    NF >= 8 && length($7) == 8 && $7 ~ /^[0-9a-f]+$/ && $1 ~ /^[0-9]+$/ {
      name = $8; for (i = 9; i <= NF; i++) name = name " " $i
      if (name ~ /^META-INF\/[^\/]*\.(SF|RSA|DSA|EC)$/ || name == "META-INF/MANIFEST.MF") next
      print $7, $1, name
    }' | LC_ALL=C sort
}

# same_content <unsigned> <signed>: the signed APK holds exactly the unsigned
# APK's entries (fails closed when either cannot be listed).
same_content() {
  local a b
  a=$(apk_content "$1") && b=$(apk_content "$2") || return 1
  [ -n "$a" ] && [ "$a" = "$b" ]
}
# --- end of the copy --------------------------------------------------------

# sums_line_for <sums> <name>: the sha256 SHA256SUMS lists for name ("" if none).
sums_line_for() {
  awk -v n="$2" 'substr($0, 67) == n || substr($0, 67) == "*" n {print $1; exit}' "$1"
}

valid_tag() { [[ $1 =~ ^v[0-9][0-9A-Za-z.+-]*$ ]]; }

cmd_wait() {
  local tag=$1 dir=$2 waited=0 names
  local limit=${WAIT_SECONDS:-900} step=${WAIT_INTERVAL:-20}
  : "${REPO:?REPO must be set}"
  valid_tag "$tag" || refuse "unexpected tag '$tag'"
  mkdir -p "$dir"
  while :; do
    names=$(gh release view "$tag" -R "$REPO" --json assets --jq '.assets[].name' 2>/dev/null || true)
    if grep -qxF "$SIGNED" <<<"$names" && grep -qxF "$SUMS" <<<"$names"; then
      rm -f "$dir/$SUMS"
      if gh release download "$tag" -R "$REPO" -p "$SUMS" -D "$dir" --clobber >/dev/null 2>&1 &&
         [ -n "$(sums_line_for "$dir/$SUMS" "$SIGNED")" ]; then
        gh release download "$tag" -R "$REPO" -p "$UNSIGNED" -D "$dir" --clobber
        gh release download "$tag" -R "$REPO" -p "$SIGNED" -D "$dir" --clobber
        echo "signed-apk: $SIGNED and its $SUMS line are on $tag (after ${waited}s)"
        return 0
      fi
    fi
    if [ "$waited" -ge "$limit" ]; then
      refuse "$SIGNED (with its $SUMS line) did not appear on $tag within ${limit}s; is the signer running? Re-run this job once it has signed"
    fi
    sleep "$step"
    waited=$((waited + step))
  done
}

cmd_verify_unsigned() {
  local tag=$1 dir=$2 apk usha
  : "${REPO:?REPO must be set}"
  valid_tag "$tag" || refuse "unexpected tag '$tag'"
  apk="$dir/$UNSIGNED"
  [ -s "$apk" ] || refuse "$UNSIGNED is missing or empty"
  usha=$(sha256 "$apk")
  if ! gh attestation verify "$apk" --repo "$REPO" \
       --signer-workflow "$REPO/$WORKFLOW" --source-ref "refs/tags/$tag" \
       --deny-self-hosted-runners --format json >"$dir/att.json" 2>"$dir/att.err"; then
    sed 's/^/  gh: /' "$dir/att.err" >&2
    refuse "attestation verification failed for $UNSIGNED ($usha)"
  fi
  # Defense in depth on gh's JSON (fails closed if the format ever changes).
  if ! jq -e --arg ref "refs/tags/$tag" --arg repo "https://github.com/$REPO" \
        --arg wf "https://github.com/$REPO/$WORKFLOW@refs/tags/$tag" --arg sha "$usha" '
        length > 0 and all(.[]; .verificationResult as $v | $v.signature.certificate as $c |
          $c.sourceRepositoryRef == $ref and $c.sourceRepositoryURI == $repo and
          $c.buildSignerURI == $wf and $c.runnerEnvironment == "github-hosted" and
          any($v.statement.subject[]; .digest.sha256 == $sha))' "$dir/att.json" >/dev/null; then
    refuse "attestation for $UNSIGNED ($usha) does not name $REPO/$WORKFLOW@refs/tags/$tag on a GitHub-hosted runner"
  fi
  echo "signed-apk: $UNSIGNED ($usha) attested by $REPO/$WORKFLOW@refs/tags/$tag"
}

cmd_check() {
  local dir=$1 u s sums usha ssha got rest
  : "${ATTESTED_SUMS:?ATTESTED_SUMS must be set}" "${EXPECTED_CERT:?EXPECTED_CERT must be set}"
  u="$dir/$UNSIGNED" s="$dir/$SIGNED" sums="$dir/$SUMS"
  for f in "$u" "$s" "$sums"; do
    [ -s "$f" ] || refuse "$(basename "$f") is missing or empty"
  done
  usha=$(sha256 "$u") ssha=$(sha256 "$s")
  [ "$(sums_line_for "$sums" "$UNSIGNED")" = "$usha" ] || refuse "$SUMS does not list $UNSIGNED with its sha256 ($usha)"
  [ "$(sums_line_for "$sums" "$SIGNED")" = "$ssha" ] || refuse "$SUMS does not list $SIGNED with its sha256 ($ssha)"
  # The signer only replaces or appends the signed APK's line (update_sums).
  rest="$dir/$SUMS.without-signed"
  awk -v n="$SIGNED" '!(substr($0, 67) == n || substr($0, 67) == "*" n)' "$sums" >"$rest"
  [ "$(sha256 "$rest")" = "$ATTESTED_SUMS" ] ||
    refuse "$SUMS without the $SIGNED line is not the attested $SUMS ($ATTESTED_SUMS): something else changed"
  same_content "$u" "$s" || refuse "$SIGNED is not made from the attested $UNSIGNED ($usha)"
  got=$(cert_of "$s") || refuse "$SIGNED does not verify"
  [ "$got" = "$EXPECTED_CERT" ] || refuse "$SIGNED has an unexpected certificate ($got), expected $EXPECTED_CERT"
  echo "signed-apk: $SIGNED ($ssha) = attested $UNSIGNED ($usha) + certificate $EXPECTED_CERT; $SUMS ok"
}

case "${1:-}" in
  wait)            [ "$#" -eq 3 ] || { echo "usage: $0 wait TAG DIR" >&2; exit 2; }; cmd_wait "$2" "$3" ;;
  verify-unsigned) [ "$#" -eq 3 ] || { echo "usage: $0 verify-unsigned TAG DIR" >&2; exit 2; }; cmd_verify_unsigned "$2" "$3" ;;
  check)           [ "$#" -eq 2 ] || { echo "usage: $0 check DIR" >&2; exit 2; }; cmd_check "$2" ;;
  *) echo "usage: $0 wait TAG DIR | verify-unsigned TAG DIR | check DIR" >&2; exit 2 ;;
esac
