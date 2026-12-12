#!/usr/bin/env bash
# pqvolt-signer: signs attested release APKs and each release's release.json,
# the tags' (release key) and the rolling dev release's (dev key); pull model,
# see ../README.md.
#
#   signer.sh [--listen] the service: a full check at start, on every ntfy
#                        trigger (coalesced: at most one per $TRIGGER_MIN_GAP s)
#                        and at least every $FALLBACK_INTERVAL s
#   signer.sh --once     one check (pass), then exit (tests, manual runs)
#
# Internal modes (started by the script itself):
#   --pass               one pass, already inside `pqvolt run -p $SECRETS_PROJECT`
#   --release <tag>      handle one release (own process, so a failure in one
#                        release never blocks the others and `set -e` holds)
#   --stream-secrets     inside `pqvolt run`: hand the trigger topic and the
#                        optional ntfy token to the listener (over a pipe)
#
# Exit codes of --release: 0 done/nothing to do, 3 refused (alert sent),
# 4 error (alert sent). Anything else is alerted by the pass.
# Exit codes of --pass/--once: 0 ok (refusals included), 5 a release hit an
# error (retried sooner), 1 the pass itself failed (vault, listing).
#
# The trigger is NOT trusted: a message on the trigger topic only starts a
# check, and a check signs nothing that is not attested (release_main).
set -Eeuo pipefail

SELF=$(readlink -f "${BASH_SOURCE[0]}")
BIN=$(dirname "$SELF")
# shellcheck source=/dev/null
. "${SIGNER_CONF:-/etc/signer/signer.conf}"
STATE_DIR=${STATE_DIR:-/data/state}
WORK_DIR=${WORK_DIR:-/work}
NVOLT_CONFIG=${NVOLT_CONFIG:-/data/nvolt}
export STATE_DIR WORK_DIR NVOLT_CONFIG

log() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }

# ntfy topic names: A-Z a-z 0-9 _ - (max 64); tokens: base64/url-safe chars.
# Both are checked before they go into a curl config (no injection).
valid_topic() { [[ $1 =~ ^[A-Za-z0-9_-]{1,64}$ ]]; }
valid_auth() { [[ $1 =~ ^[A-Za-z0-9._~+/=-]{1,512}$ ]]; }
valid_id() { [[ $1 =~ ^[A-Za-z0-9_-]{1,64}$ ]]; }

# curl_cfg <url> [token]: a curl config for -K. Topic (in the url) and token are
# secrets: they reach curl only this way, never on a command line or in a log.
curl_cfg() {
  printf 'url = "%s"\n' "$1"
  if [ -n "${2:-}" ]; then printf 'header = "Authorization: Bearer %s"\n' "$2"; fi
}

# ntfy_auth: NTFY_AUTH when set and well-formed, else "".
ntfy_auth() {
  if [ -n "${NTFY_AUTH:-}" ] && valid_auth "$NTFY_AUTH"; then printf '%s' "$NTFY_AUTH"; fi
}

# ntfy <title> <priority> <tags> <message>: a notification to the phone topic
# (NTFY_TOPIC). Never to the trigger topic: the two must differ.
ntfy() {
  if [ -z "${NTFY_TOPIC:-}" ]; then
    log "ntfy: NTFY_TOPIC not set, notification not sent: $1"
    return 0
  fi
  if ! valid_topic "$NTFY_TOPIC"; then
    log "ntfy: NTFY_TOPIC is not a valid ntfy topic name, notification not sent: $1"
    return 0
  fi
  if [ "$NTFY_TOPIC" = "${PQVOLT_SIGNER_TOPIC:-}" ]; then
    log "ntfy: NTFY_TOPIC equals PQVOLT_SIGNER_TOPIC, notification not sent: $1"
    return 0
  fi
  if ! printf '%s' "$4" | curl -fsS -m 30 --retry 2 -o /dev/null \
      -H "Title: $1" -H "Priority: $2" -H "Tags: $3" --data-binary @- \
      -K <(curl_cfg "${NTFY_SERVER%/}/$NTFY_TOPIC" "$(ntfy_auth)"); then
    log "ntfy: sending failed: $1"
  fi
}

# alert <key> <title> <message>: ntfy at high priority, but an identical
# key+message is sent at most once per $ALERT_REPEAT_SECONDS (state survives restarts).
alert() {
  local key=$1 title=$2 msg=$3 dir="$STATE_DIR/alerts" f now
  mkdir -p "$dir"
  f="$dir/$(printf '%s\n%s' "$key" "$msg" | sha256sum | cut -c1-32)"
  now=$(date +%s)
  if [ -f "$f" ] && [ $(( now - $(stat -c %Y "$f") )) -lt "${ALERT_REPEAT_SECONDS:-3600}" ]; then
    log "alert suppressed (sent less than ${ALERT_REPEAT_SECONDS:-3600}s ago): $title: $msg"
    return 0
  fi
  touch "$f"
  log "ALERT: $title: $msg"
  ntfy "$title" high warning "$msg"
}

sha256() { sha256sum "$1" | cut -d' ' -f1; }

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

# ---------------------------------------------------------------- one release
release_main() {
  # tag/w/sha/is_dev/rel are global on purpose: the EXIT trap, update_sums and
  # release_json_main use them.
  tag=$1
  local got prerelease=""
  rel=""
  refuse() { alert "$tag" "pqvolt signer REFUSED $tag" "$1"; exit 3; }
  # Unexpected failure: alert once (from the main shell, not from a $(...)), exit 4.
  trap 'rc=$?; if [ "$BASH_SUBSHELL" -eq 0 ]; then alert "$tag" "pqvolt signer error ($tag)" "line $LINENO: $BASH_COMMAND (exit $rc), see container logs"; fi; exit 4' ERR

  # The rolling dev release (tag $DEV_TAG) is handled like a tag, with the dev
  # invariants below; nothing else is: no other name, no regex shortcut.
  is_dev=""
  if [ "$tag" = "$DEV_TAG" ]; then
    is_dev=1
  else
    [[ $tag =~ $TAG_REGEX ]] || refuse "tag '$tag' does not match $TAG_REGEX (or the dev release $DEV_TAG)"
  fi
  umask 077
  mkdir -p "$STATE_DIR/done"
  w=$(mktemp -d "$WORK_DIR/release.XXXXXX")
  trap 'rm -rf "$w"' EXIT

  rel=$(gh api "repos/$REPO/releases/tags/$tag")
  [ "$(jq -r '.tag_name' <<<"$rel")" = "$tag" ] || refuse "GitHub returned a different release for $tag"
  [ "$(jq -r '.draft' <<<"$rel")" = false ] || { log "$tag: draft, skipped"; return 0; }
  # rc releases are GitHub prereleases (v1.0.25.2-rc1) and are signed too. The
  # dev release is always one: a full (non-pre) release named dev is not ours.
  if [ "$(jq -r '.prerelease' <<<"$rel")" = true ]; then
    prerelease=" (prerelease)"
  elif [ -n "$is_dev" ]; then
    refuse "the $tag release is not a prerelease; the rolling dev release always is"
  fi
  has() { jq -e --arg n "$1" 'any(.assets[]; .name == $n)' <<<"$rel" >/dev/null; }

  # 1. the APK (when the release has one), 2. release.json (when release.yml
  # published release-unsigned.json): it lists the signed APK, so it is made
  # after step 1.
  signed_apk=""
  if [ -n "$is_dev" ]; then
    log "$tag: the dev release has no APK (the dev app is not built yet), release.json only"
  elif has "$UNSIGNED_ASSET"; then
    apk_main
  else
    log "$tag: no $UNSIGNED_ASSET, no APK to sign"
  fi
  release_json_main
}

# verify_attested <file> <sha256> [<ref> [<commit>]]: built by
# $SIGNER_WORKFLOW of $REPO from <ref> (default refs/tags/$tag) on a
# GitHub-hosted runner, and with <commit>: from that very commit (gh, then the
# exact-match check on gh's JSON). Never sign when this fails.
verify_attested() {
  local f=$1 fsha=$2 ref=${3:-refs/tags/$tag} commit=${4:-} name; name=$(basename "$1")
  local dig=()
  if [ -n "$commit" ]; then dig=(--source-digest "$commit"); fi
  if ! gh attestation verify "$f" --repo "$REPO" \
       --signer-workflow "$REPO/$SIGNER_WORKFLOW" --source-ref "$ref" ${dig[@]+"${dig[@]}"} \
       --deny-self-hosted-runners --format json >"$w/att.json" 2>"$w/att.err"; then
    sed 's/^/  gh: /' "$w/att.err"
    refuse "attestation verification failed for $name ($fsha, $ref${commit:+ at $commit}): $(tr '\n' ' ' <"$w/att.err" | cut -c1-300)"
  fi
  # Defense in depth on gh's JSON (fails closed if the format ever changes):
  # gh's --signer-workflow is a regex prefix, so the exact URI is checked here.
  if ! jq -e --arg ref "$ref" --arg repo "https://github.com/$REPO" \
        --arg wf "https://github.com/$REPO/$SIGNER_WORKFLOW@$ref" --arg sha "$fsha" --arg commit "$commit" '
        length > 0 and all(.[]; .verificationResult as $v | $v.signature.certificate as $c |
          $c.sourceRepositoryRef == $ref and $c.sourceRepositoryURI == $repo and
          $c.buildSignerURI == $wf and $c.runnerEnvironment == "github-hosted" and
          ($commit == "" or $c.sourceRepositoryDigest == $commit) and
          any($v.statement.subject[]; .digest.sha256 == $sha))' "$w/att.json" >/dev/null; then
    refuse "attestation for $name ($fsha) does not name $REPO/$SIGNER_WORKFLOW@$ref${commit:+ at $commit} on a GitHub-hosted runner"
  fi
}

# ---------------------------------------------------------------- the APK
# apk_main: verify the tag's unsigned APK, sign it (or accept the one signed
# earlier), keep SHA256SUMS right. Sets signed_apk to the signed file.
apk_main() {
  local got

  # SHA256SUMS of the release (may be absent; then one is created).
  mkdir -p "$w/sums" "$w/new" "$w/in"
  if has "$SUMS_ASSET"; then
    gh release download "$tag" -R "$REPO" -p "$SUMS_ASSET" -D "$w/sums"
  fi
  sums_line_for() { # name -> sha from SHA256SUMS ("" if none)
    [ -f "$w/sums/$SUMS_ASSET" ] || return 0
    awk -v n="$1" 'substr($0, 67) == n || substr($0, 67) == "*" n {print $1; exit}' "$w/sums/$SUMS_ASSET"
  }

  # The tag's unsigned APK is verified first, also when a signed APK is already
  # there: an "already signed" APK is only accepted when it holds exactly this
  # attested APK (never just any APK signed with $EXPECTED_CERT, e.g. an old
  # release's, uploaded to a new tag).
  local signed_already=""
  if has "$SIGNED_ASSET"; then signed_already=1; fi
  log "$tag$prerelease: ${signed_already:+signed APK present, }verifying the unsigned APK"
  gh release download "$tag" -R "$REPO" -p "$UNSIGNED_ASSET" -D "$w/in"
  local apk="$w/in/$UNSIGNED_ASSET"
  [ -s "$apk" ] || refuse "downloaded $UNSIGNED_ASSET is empty"
  local usha; usha=$(sha256 "$apk")

  # Provenance: built by $SIGNER_WORKFLOW of $REPO from refs/tags/$tag on a
  # GitHub-hosted runner. Never sign when this fails.
  verify_attested "$apk" "$usha"
  local listed; listed=$(sums_line_for "$UNSIGNED_ASSET")
  if [ -n "$listed" ] && [ "$listed" != "$usha" ]; then
    refuse "$UNSIGNED_ASSET ($usha) does not match the release's $SUMS_ASSET ($listed)"
  fi

  if [ -n "$signed_already" ]; then
    # Signed already (by an earlier pass, or by hand). Make sure it is ours, made
    # from this tag's attested APK, and that SHA256SUMS lists it (an earlier
    # pass may have died between uploads).
    gh release download "$tag" -R "$REPO" -p "$SIGNED_ASSET" -D "$w/in"
    got=$(cert_of "$w/in/$SIGNED_ASSET") || refuse "$SIGNED_ASSET on $tag does not verify"
    [ "$got" = "$EXPECTED_CERT" ] || refuse "$SIGNED_ASSET on $tag is signed with an unexpected certificate ($got)"
    same_content "$apk" "$w/in/$SIGNED_ASSET" ||
      refuse "$SIGNED_ASSET on $tag is not made from the tag's attested $UNSIGNED_ASSET ($usha); not accepted"
    sha=$(sha256 "$w/in/$SIGNED_ASSET")
    case "$(sums_line_for "$SIGNED_ASSET")" in
      "$sha") log "$tag: already signed, $SUMS_ASSET lists it" ;;
      "")     update_sums; log "$tag: already signed, added $SIGNED_ASSET to $SUMS_ASSET"
              ntfy "pqvolt $tag: SHA256SUMS completed" default white_check_mark "$SIGNED_ASSET sha256 $sha" ;;
      *)      refuse "$SUMS_ASSET on $tag lists a different sha256 for $SIGNED_ASSET than the uploaded file ($sha)" ;;
    esac
    mark_done
    signed_apk="$w/in/$SIGNED_ASSET"
    return 0
  fi

  log "$tag: attestation OK ($REPO/$SIGNER_WORKFLOW@refs/tags/$tag), unsigned sha256 $usha"

  # Sign: the keystore exists only inside this pqvolt run (sign-apk.sh), which
  # sees neither the GitHub token nor the ntfy topics/token.
  log "$tag: signing (pqvolt run -p $SIGNING_PROJECT)"
  env -u GH_TOKEN -u GITHUB_TOKEN -u NTFY_TOPIC -u PQVOLT_SIGNER_TOPIC -u NTFY_AUTH \
    pqvolt run -q -p "$SIGNING_PROJECT" -- "$BIN/sign-apk.sh" "$apk" "$w/new/$SIGNED_ASSET"
  got=$(cert_of "$w/new/$SIGNED_ASSET") || refuse "signed APK does not verify"
  [ "$got" = "$EXPECTED_CERT" ] || refuse "signed APK has an unexpected certificate $got (expected $EXPECTED_CERT); not uploaded"
  zipalign -c -P 16 4 "$w/new/$SIGNED_ASSET" >/dev/null || refuse "signed APK is not 16 KB page aligned"
  sha=$(sha256 "$w/new/$SIGNED_ASSET")

  gh release upload "$tag" "$w/new/$SIGNED_ASSET" -R "$REPO" --clobber
  log "$tag: uploaded $SIGNED_ASSET ($sha)"
  update_sums
  mark_done
  signed_apk="$w/new/$SIGNED_ASSET"
  log "$tag: APK done"
  ntfy "pqvolt $tag signed" default white_check_mark,android "pqvolt $tag$prerelease signed: $SIGNED_ASSET sha256 $sha"
}

# ---------------------------------------------------------------- release.json
# release_json_main: user ruling 3 (2026-12-11), "use our own hybrid
# signature". release.yml publishes a tag's release.json as
# $UNSIGNED_JSON_ASSET (attested by the tag run). The signer enforces "build
# once, promote" itself (H1 of the rc1 review), never trusting the tag's own
# workflow for it:
#   - $UNSIGNED_JSON_ASSET is attested by $SIGNER_WORKFLOW at refs/tags/$tag
#     AND at the commit its "commit" field names (sourceRepositoryDigest);
#   - that commit is on develop (GitHub's compare: develop...commit is
#     "behind" or "identical"); a commit only on another branch, dist
#     included, has no develop build and is refused;
#   - every cli, cli-alias, helper and module asset it lists is downloaded from the
#     release, has the listed sha256 and size, and is attested by
#     $SIGNER_WORKFLOW at refs/heads/develop at that commit (the develop
#     build), checked like the tag's files.
# Then the signed APK of step 1 is added (name, sha256, size) and the result is
# published as $JSON_ASSET with $JSON_SIG_ASSET, signed with the release key
# (the key is in the vault, project $RELEASE_KEY_PROJECT, read through
# `pqvolt run` by bin/release-sign.sh: `pqvolt release-key sign --release
# $tag`, which signs only a valid release.json for $tag). The key is used by a
# process that sees neither the GitHub token nor the ntfy secrets. Signing is
# deterministic, so a pass rebuilds both files from the attested input and
# uploads only when the published ones differ (an earlier pass that died
# between uploads, or a replaced file, is repaired; a repair is alerted). The
# signature is uploaded before release.json.
#
# The rolling dev release (tag $DEV_TAG; user ruling 2026-12-11: all signing
# keys in the vault, none in GitHub secrets) takes the same path with these
# differences, and no others:
#   - it must be a prerelease; there is no APK (step 1 is skipped);
#   - $UNSIGNED_JSON_ASSET is attested at refs/heads/develop (the develop run
#     that built it, not a tag ref), at the commit it names; its binaries and
#     modules are attested at refs/heads/develop at that same commit (as H1);
#   - the key is the dev key (vault project $DEV_KEY_PROJECT, variable
#     DEV_SIGNING_KEY), trusted only by pqvolt-dev; `release-key sign
#     --release dev` signs only a valid release.json for "dev".
# Ruling: the dev commit must be develop's HEAD or an ancestor of it (the same
# behind/identical compare as for tags), not only HEAD. A rolling release stays
# published while develop moves on (docs-only pushes build nothing, and a
# newer push needs minutes to rebuild); requiring HEAD would leave dev unsigned
# in exactly those windows. An ancestor is still a commit that went through
# develop and whose files are attested there; a commit off develop is refused.
# Never twice for different content: GitHub release id -> sha256 of the
# attested release-unsigned.json signed for it ($STATE_DIR/dev-signed/<id>).
# Every new develop push re-creates the release (new id), so it is simply
# signed again; the same release showing other content later is refused and
# alerted (someone replaced a file in it), and nothing is signed.
release_json_main() {
  has "$UNSIGNED_JSON_ASSET" || { log "$tag: no $UNSIGNED_JSON_ASSET (released before release.json signing), nothing to sign"; return 0; }
  mkdir -p "$w/rj" "$w/rjout" "$w/pub" "$w/bin"
  gh release download "$tag" -R "$REPO" -p "$UNSIGNED_JSON_ASSET" -D "$w/rj"
  local u="$w/rj/$UNSIGNED_JSON_ASSET" ush rel_in commit status
  [ -s "$u" ] || refuse "downloaded $UNSIGNED_JSON_ASSET is empty"
  ush=$(sha256 "$u")
  rel_in=$(jq -r '.release // ""' "$u" 2>/dev/null) || refuse "$UNSIGNED_JSON_ASSET is not JSON"
  [ "$rel_in" = "$tag" ] || refuse "$UNSIGNED_JSON_ASSET is for release '$rel_in', not $tag"
  commit=$(jq -r '.commit // ""' "$u")
  [[ $commit =~ ^[0-9a-f]{40}$ ]] || refuse "$UNSIGNED_JSON_ASSET names no full commit ('$commit')"
  local uref="refs/tags/$tag" key_var=RELEASE_SIGNING_KEY key_project=$RELEASE_KEY_PROJECT key_env=$RELEASE_KEY_ENV keyname="release key"
  if [ -n "$is_dev" ]; then
    uref=refs/heads/develop key_var=DEV_SIGNING_KEY key_project=$DEV_KEY_PROJECT key_env=default keyname="dev key"
    [[ $(jq -r '.channel // ""' "$u") = dev ]] || refuse "$UNSIGNED_JSON_ASSET of the dev release is not channel dev"
  fi
  verify_attested "$u" "$ush" "$uref" "$commit"
  if [ -n "$is_dev" ]; then dev_check_unchanged "$ush"; fi
  status=$(gh api "repos/$REPO/compare/develop...$commit" | jq -r '.status // ""') ||
    refuse "cannot compare $commit with develop"
  case $status in
    behind | identical) ;;
    *) refuse "$tag is at $commit, which is not on develop (compare develop...$commit: '$status'); only develop builds are promoted" ;;
  esac
  if jq -e --arg n "$SIGNED_ASSET" 'any(.assets[]; .name == $n)' "$u" >/dev/null; then
    refuse "$UNSIGNED_JSON_ASSET already lists $SIGNED_ASSET"
  fi
  # The develop build: every binary and module the release.json lists.
  local name lsha lsize f nb=0
  while IFS=$'\t' read -r name lsha lsize; do
    [[ $name =~ ^[A-Za-z0-9._+-]+$ && $name != .* ]] || refuse "$UNSIGNED_JSON_ASSET lists a bad file name '$name'"
    has "$name" || refuse "$UNSIGNED_JSON_ASSET lists $name, but the release has no such file"
    gh release download "$tag" -R "$REPO" -p "$name" -D "$w/bin"
    f="$w/bin/$name"
    [ "$(sha256 "$f")" = "$lsha" ] && [ "$(stat -c %s "$f")" = "$lsize" ] ||
      refuse "$name on $tag is not the file $UNSIGNED_JSON_ASSET lists (sha256 $lsha, $lsize bytes)"
    verify_attested "$f" "$lsha" refs/heads/develop "$commit"
    rm -f "$f"
    nb=$((nb + 1))
  done < <(jq -r '.assets[] | select(.kind == "cli" or .kind == "cli-alias" or .kind == "helper" or .kind == "module") | [.name, .sha256, (.size | tostring)] | @tsv' "$u")
  [ "$nb" -gt 0 ] || refuse "$UNSIGNED_JSON_ASSET lists no CLI binary or module"
  log "$tag: $nb binaries/modules are the develop build of $commit (attested)"
  local rc=0
  env -u GH_TOKEN -u GITHUB_TOKEN -u NTFY_TOPIC -u PQVOLT_SIGNER_TOPIC -u NTFY_AUTH \
    pqvolt run -q -p "$key_project" -e "$key_env" -- "$BIN/release-sign.sh" "$key_var" "$tag" "$u" "$w/rjout/$JSON_ASSET" ${signed_apk:+"$signed_apk"} || rc=$?
  case $rc in
    0) ;;
    10) refuse "pqvolt release-key sign refused $UNSIGNED_JSON_ASSET" ;;
    11) refuse "the new $JSON_ASSET.sig does not verify" ;;
    *)
      alert "$tag" "pqvolt signer error ($tag)" "$keyname unavailable (vault project $key_project, exit $rc); $JSON_ASSET not signed (see README, signing keys)"
      exit 4 ;;
  esac
  local jsha; jsha=$(sha256 "$w/rjout/$JSON_ASSET")

  # Up to date already?
  local had="" same=1
  for f in "$JSON_ASSET" "$JSON_SIG_ASSET"; do
    if has "$f"; then
      gh release download "$tag" -R "$REPO" -p "$f" -D "$w/pub"
      cmp -s "$w/pub/$f" "$w/rjout/$f" || { same=""; had=1; }
    else
      same=""
    fi
  done
  if [ -n "$same" ]; then
    log "$tag: $JSON_ASSET is signed and current ($jsha)"
    if [ -n "$is_dev" ]; then dev_mark_signed "$ush"; fi
    return 0
  fi
  # The signature first: clients use a release only once release.json is
  # there, so a release is never seen with release.json but without its
  # signature (M3 of the rc1 review).
  gh release upload "$tag" "$w/rjout/$JSON_SIG_ASSET" -R "$REPO" --clobber
  gh release upload "$tag" "$w/rjout/$JSON_ASSET" -R "$REPO" --clobber
  log "$tag: uploaded $JSON_SIG_ASSET and $JSON_ASSET ($jsha)${signed_apk:+ (lists $SIGNED_ASSET)}"
  if [ -n "$is_dev" ]; then dev_mark_signed "$ush"; fi
  if [ -n "$had" ]; then
    alert "$tag" "pqvolt signer: $tag release.json replaced" "a published $JSON_ASSET or $JSON_SIG_ASSET differed from what the signer signs and was replaced ($jsha); check the release"
  else
    ntfy "pqvolt $tag release.json signed" default white_check_mark "pqvolt $tag$prerelease: $JSON_ASSET sha256 $jsha signed with the $keyname"
  fi
}

# dev_check_unchanged <sha256 of release-unsigned.json>: the dev release was
# signed before (same GitHub release id) for other content: refuse, alert.
# Fails closed when the id is missing.
dev_check_unchanged() {
  local id prev
  id=$(jq -r '.id // ""' <<<"$rel"); [[ $id =~ ^[0-9]+$ ]] || refuse "the $tag release has no numeric id"
  prev=$(cat "$STATE_DIR/dev-signed/$id" 2>/dev/null) || return 0
  [ "$prev" = "$1" ] ||
    refuse "the $tag release $id was signed for $prev and now holds $UNSIGNED_JSON_ASSET $1: a signed dev release changed; not signing it again (a new develop build is a new release and is signed normally)"
}

# dev_mark_signed <sha256 of release-unsigned.json>: remember it for this
# release id (only the newest dev release is kept).
dev_mark_signed() {
  local id; id=$(jq -r '.id' <<<"$rel")
  mkdir -p "$STATE_DIR/dev-signed"
  find "$STATE_DIR/dev-signed" -type f ! -name "$id" -delete
  printf '%s\n' "$1" >"$STATE_DIR/dev-signed/$id"
}

# mark_done: the done marker holds the signed APK's sha256 ($sha), which
# later passes compare with the release's SHA256SUMS (check_done).
mark_done() { printf '%s\n' "$sha" >"$STATE_DIR/done/$tag"; }

# check_done <tag>: a release marked done still lists, in its SHA256SUMS, the
# sha256 recorded in the marker for $SIGNED_ASSET. Fails (so the release is
# fully re-checked) on drift, on a marker from an older signer (empty) or
# when SHA256SUMS cannot be read.
check_done() {
  local t=$1 want d line
  want=$(cat "$STATE_DIR/done/$t" 2>/dev/null) || return 1
  [[ $want =~ ^[0-9a-f]{64}$ ]] || return 1
  d=$(mktemp -d "$WORK_DIR/done.XXXXXX")
  if gh release download "$t" -R "$REPO" -p "$SUMS_ASSET" -D "$d" 2>/dev/null; then
    line=$(awk -v n="$SIGNED_ASSET" 'substr($0, 67) == n || substr($0, 67) == "*" n {print $1; exit}' "$d/$SUMS_ASSET")
  fi
  rm -rf "$d"
  [ "${line:-}" = "$want" ]
}

# Replace (or add) the line for $SIGNED_ASSET in SHA256SUMS, keep every other
# line as it is, upload only that asset. Uses $tag, $w, $sha of release_main.
update_sums() {
  local src="$w/sums/$SUMS_ASSET" dst="$w/new/$SUMS_ASSET"
  [ -f "$src" ] || : >"$src"
  awk -v n="$SIGNED_ASSET" -v l="$sha  $SIGNED_ASSET" '
    substr($0, 67) == n || substr($0, 67) == "*" n { if (!d) print l; d = 1; next }
    { print }
    END { if (!d) print l }' "$src" >"$dst"
  gh release upload "$tag" "$dst" -R "$REPO" --clobber
  log "$tag: updated $SUMS_ASSET ($SIGNED_ASSET $sha)"
}

# ---------------------------------------------------------------- one pass
pass_main() {
  if [ -z "${GH_TOKEN:-}" ] || [ -z "${NTFY_TOPIC:-}" ]; then
    log "error: GH_TOKEN and NTFY_TOPIC must come from vault project $SECRETS_PROJECT"
    return 1
  fi
  # No signing without a working phone channel: a mixed-up topic would send the
  # notifications to the signer's own trigger topic (and nobody would see them).
  if [ "$NTFY_TOPIC" = "${PQVOLT_SIGNER_TOPIC:-}" ]; then
    log "error: NTFY_TOPIC and PQVOLT_SIGNER_TOPIC are the same topic in vault project $SECRETS_PROJECT; they must differ (see README)"
    return 1
  fi
  mkdir -p "$STATE_DIR/done"
  local list tag unsigned signed ujson jsig work rc n=0 errors=0
  if ! list=$(gh api --paginate "repos/$REPO/releases?per_page=100" | jq -rs \
       --arg u "$UNSIGNED_ASSET" --arg s "$SIGNED_ASSET" --arg uj "$UNSIGNED_JSON_ASSET" --arg js "$JSON_SIG_ASSET" \
       --arg j "$JSON_ASSET" --arg dev "$DEV_TAG" '
       add // [] | .[] | select(.draft | not) | select(.tag_name | startswith("v") or . == $dev) |
       [.tag_name, (any(.assets[]; .name == $u)), (any(.assets[]; .name == $s)),
        (any(.assets[]; .name == $uj)), (any(.assets[]; .name == $js) and any(.assets[]; .name == $j))] | @tsv'); then
    alert "list" "pqvolt signer error" "listing releases of $REPO failed, see container logs"
    return 1
  fi
  while IFS=$'\t' read -r tag unsigned signed ujson jsig; do
    [ -n "$tag" ] || continue
    work=""
    if [ "$tag" = "$DEV_TAG" ]; then unsigned=false; fi   # the dev release has no APK
    if [ "$unsigned" = true ]; then
      if [ "$signed" = true ] && [ -e "$STATE_DIR/done/$tag" ]; then
        if ! check_done "$tag"; then
          log "$tag: $SUMS_ASSET no longer lists the signed sha256 recorded when it was done; checking it again"
          rm -f "$STATE_DIR/done/$tag"
          work=1
        fi
      else
        work=1
      fi
    fi
    # release.json not signed yet, or only its signature uploaded (a pass
    # that died between the two uploads: the signature goes up first).
    if [ "$ujson" = true ] && [ "$jsig" != true ]; then work=1; fi
    [ -n "$work" ] || continue
    n=$((n + 1))
    rc=0
    "$SELF" --release "$tag" || rc=$?
    case $rc in
      0|3) ;;
      4) errors=$((errors + 1)) ;;
      *) errors=$((errors + 1))
         alert "$tag" "pqvolt signer error ($tag)" "release handler exited $rc, see container logs" ;;
    esac
  done <<<"$list"
  if [ "$errors" -eq 0 ]; then
    log "pass done ($n release(s) needed work)"
  else
    log "pass done ($n release(s) needed work, $errors with errors)"
  fi
  date +%s >"$STATE_DIR/heartbeat"
  [ "$errors" -eq 0 ] || return 5
}

# Refresh the vault clone (read-only deploy key), so rotated secrets and new
# grants arrive without a restart. A failed pull is logged; the last clone is used.
refresh_vault() {
  local dir="$NVOLT_CONFIG/orgs/$VAULT_REPO"
  [ -d "$dir/.git" ] || return 0
  git -C "$dir" pull --ff-only -q || log "warning: git pull of vault $VAULT_REPO failed, using the local copy"
}

outer_pass() {
  mkdir -p "$STATE_DIR"
  exec 9>>"$STATE_DIR/signer.lock"
  if ! flock -n 9; then
    log "another signer pass holds the lock, skipping"
    exec 9>&-
    return 75
  fi
  local rc=0
  refresh_vault
  pqvolt run -q -p "$SECRETS_PROJECT" -- "$SELF" --pass || rc=$?
  [ "$rc" -eq 0 ] || log "pass failed (exit $rc)"
  exec 9>&-
  return "$rc"
}

# ---------------------------------------------------------------- trigger listener
# The listener holds an ntfy JSON stream open on the TRIGGER topic
# (PQVOLT_SIGNER_TOPIC; never the phone topic) and runs a full check:
#   - at start, then at least every $FALLBACK_INTERVAL s (also when ntfy is down);
#   - after a trigger message, at most once per $TRIGGER_MIN_GAP s (a flood
#     coalesces into one check per gap);
#   - $CHECK_RETRY s after a check that failed or hit a release error.
# Checks run one at a time in this process (and under the flock of outer_pass,
# so a manual `--once` never overlaps). A message's content is only log text,
# sanitised; the last message id is kept in $STATE_DIR/ntfy-since, and every
# (re)connect asks for `?since=<that id>`, so nothing in ntfy's cache is missed.
# This process never holds the GitHub token; the trigger topic and the optional
# ntfy token are read from the vault on each connect (so rotations arrive).

# --stream-secrets (inside pqvolt run -p $SECRETS_PROJECT): two lines on stdout
# (a pipe to the listener): the trigger topic and the ntfy token (may be empty).
stream_secrets_main() {
  local t=${PQVOLT_SIGNER_TOPIC:-} a=${NTFY_AUTH:-}
  if [ -z "$t" ]; then
    log "PQVOLT_SIGNER_TOPIC is not in vault project $SECRETS_PROJECT: no trigger stream, checks at start and every ${FALLBACK_INTERVAL}s only" >&2
    exit 3
  fi
  if ! valid_topic "$t"; then
    log "PQVOLT_SIGNER_TOPIC is not a valid ntfy topic name (A-Z a-z 0-9 _ -, at most 64): no trigger stream" >&2
    exit 3
  fi
  if [ "$t" = "${NTFY_TOPIC:-}" ]; then
    log "PQVOLT_SIGNER_TOPIC equals NTFY_TOPIC: not subscribing (the phone topic must never be the trigger topic)" >&2
    exit 3
  fi
  if [ -n "$a" ] && ! valid_auth "$a"; then
    log "NTFY_AUTH has unexpected characters and is ignored" >&2
    a=""
  fi
  printf '%s\n%s\n' "$t" "$a"
}

# Listener state (globals: the TERM trap and the helpers share them).
S_PID="" S_FD="" S_TOPIC="" S_AUTH="" S_OPEN=0 S_OPENED_AT=0 S_LAST_DATA=0 S_PARTIAL=""
S_NEXT_CONNECT=0 S_BACKOFF=0 S_RC=0 S_START=0
S_PENDING=0 S_TRIGGERS=0 S_LAST_CHECK=0 S_NEXT_FULL=0 S_FULL_WHY="start"

# stream_err: curl's last error, printable only, secrets blanked.
stream_err() {
  local e
  e=$(tr -cd '[:print:]\n' <"$WORK_DIR/stream.err" 2>/dev/null | tail -n 2 | tr '\n' ' ' | cut -c1-200) || true
  if [ -n "$S_TOPIC" ]; then e=${e//"$S_TOPIC"/***}; fi
  if [ -n "$S_AUTH" ]; then e=${e//"$S_AUTH"/***}; fi
  printf '%s' "${e:-no output}"
}

# schedule_reconnect ok|fail: a connection that was open for a while reconnects
# after RECONNECT_MIN; anything else backs off (doubling up to RECONNECT_MAX).
schedule_reconnect() {
  if [ "$1" = ok ]; then
    S_BACKOFF=$RECONNECT_MIN
    S_NEXT_CONNECT=$((EPOCHSECONDS + RECONNECT_MIN))
  else
    S_NEXT_CONNECT=$((EPOCHSECONDS + S_BACKOFF))
    S_BACKOFF=$((S_BACKOFF * 2))
    if [ "$S_BACKOFF" -gt "$RECONNECT_MAX" ]; then S_BACKOFF=$RECONNECT_MAX; fi
  fi
}

connect() {
  local secrets since url
  refresh_vault
  S_TOPIC="" S_AUTH=""
  if secrets=$(pqvolt run -q -p "$SECRETS_PROJECT" -- "$SELF" --stream-secrets); then
    { IFS= read -r S_TOPIC; IFS= read -r S_AUTH; } <<<"$secrets" || true
  fi
  if [ -z "$S_TOPIC" ]; then
    log "trigger stream: no trigger topic (see above), next try in ${S_BACKOFF}s"
    return 1
  fi
  since=$(cat "$STATE_DIR/ntfy-since" 2>/dev/null) || true
  if valid_id "$since"; then
    log "trigger stream: connecting (since message $since)"
  else
    since=$S_START
    log "trigger stream: connecting (since the listener started)"
  fi
  url="${NTFY_SERVER%/}/$S_TOPIC/json?since=$since"
  mkdir -p "$WORK_DIR"
  exec {S_FD}< <(exec curl -sS -N -f --connect-timeout 20 -m "$STREAM_MAX_SECONDS" \
    -K <(curl_cfg "$url" "$S_AUTH") 2>"$WORK_DIR/stream.err")
  S_PID=$!
  S_OPEN=0 S_PARTIAL="" S_LAST_DATA=$EPOCHSECONDS
}

disconnect() {
  [ -n "$S_PID" ] || return 0
  exec {S_FD}<&-
  kill "$S_PID" 2>/dev/null || true
  S_RC=0
  wait "$S_PID" 2>/dev/null || S_RC=$?
  S_PID="" S_FD=""
}

save_since() {
  printf '%s\n' "$1" >"$STATE_DIR/ntfy-since.tmp" && mv -f "$STATE_DIR/ntfy-since.tmp" "$STATE_DIR/ntfy-since"
}

# handle_line <json>: one ntfy stream line. Only the event type, id, topic and a
# sanitised, truncated message text are taken from it.
handle_line() {
  local f ev id topic msg
  touch "$STATE_DIR/stream.alive"
  if ! f=$(jq -r 'def clean($n): tostring | gsub("[^A-Za-z0-9 ._:+/-]"; "") | .[0:$n];
        if type == "object" then
          [(.event // "" | clean(32)), (.id // "" | clean(64)),
           (.topic // "" | tostring | gsub("[^A-Za-z0-9_-]"; "") | .[0:80]),
           (.message // "" | clean(120))] | join("\u001f")
        else error("not an object") end' <<<"$1" 2>/dev/null) || [ -z "$f" ]; then
    log "trigger stream: unreadable line ignored"
    return 0
  fi
  IFS=$'\x1f' read -r ev id topic msg <<<"$f" || true
  S_OPEN=1
  if [ "$S_OPENED_AT" -eq 0 ]; then S_OPENED_AT=$EPOCHSECONDS; fi
  case $ev in
    open) log "trigger stream: connected" ;;
    keepalive) ;;
    message)
      if [ "$topic" != "$S_TOPIC" ]; then
        log "trigger stream: message for another topic ignored"
        return 0
      fi
      if valid_id "$id"; then save_since "$id"; else id="?"; fi
      S_PENDING=1
      S_TRIGGERS=$((S_TRIGGERS + 1))
      if [ "$S_TRIGGERS" -le 3 ]; then
        log "trigger: message $id \"$msg\" (only starts a check)"
      elif [ "$S_TRIGGERS" -eq 4 ]; then
        log "trigger: more messages, coalesced into the next check (not logged)"
      fi ;;
    *) ;;   # poll_request, message_delete, ...: not triggers
  esac
}

# read_stream: wait up to 1 s for a line (the listener's clock tick).
read_stream() {
  local line="" rc=0
  IFS= read -r -t 1 -u "$S_FD" line || rc=$?
  if [ "$rc" -eq 0 ]; then
    S_LAST_DATA=$EPOCHSECONDS
    handle_line "$S_PARTIAL$line"
    S_PARTIAL=""
    return 0
  fi
  if [ "$rc" -gt 128 ]; then                 # timeout: keep a partial line
    if [ -n "$line" ]; then S_PARTIAL+=$line; S_LAST_DATA=$EPOCHSECONDS; fi
    if [ $((EPOCHSECONDS - S_LAST_DATA)) -gt "$STREAM_IDLE_TIMEOUT" ]; then
      disconnect
      log "trigger stream: nothing received for ${STREAM_IDLE_TIMEOUT}s, reconnecting in ${S_BACKOFF}s"
      schedule_reconnect fail
    fi
    return 0
  fi
  # end of stream
  if [ -n "$S_PARTIAL$line" ]; then handle_line "$S_PARTIAL$line"; fi
  S_PARTIAL=""
  disconnect
  if [ "$S_OPEN" = 1 ] && [ $((EPOCHSECONDS - S_OPENED_AT)) -ge 60 ]; then
    log "trigger stream: connection closed (curl exit $S_RC), reconnecting in ${RECONNECT_MIN}s"
    schedule_reconnect ok
  else
    log "trigger stream: connection failed (curl exit $S_RC: $(stream_err)), next try in ${S_BACKOFF}s"
    schedule_reconnect fail
  fi
  S_OPENED_AT=0
}

maybe_check() {
  local why rc=0
  if [ "$EPOCHSECONDS" -ge "$S_NEXT_FULL" ]; then
    why=$S_FULL_WHY
  elif [ "$S_PENDING" = 1 ] && [ $((EPOCHSECONDS - S_LAST_CHECK)) -ge "$TRIGGER_MIN_GAP" ]; then
    why="$S_TRIGGERS trigger message(s)"
  else
    return 0
  fi
  log "check ($why)"
  S_LAST_CHECK=$EPOCHSECONDS S_PENDING=0 S_TRIGGERS=0
  outer_pass || rc=$?
  case $rc in
    0)  S_NEXT_FULL=$((EPOCHSECONDS + FALLBACK_INTERVAL)) S_FULL_WHY="fallback, last check ${FALLBACK_INTERVAL}s ago" ;;
    75) S_PENDING=1 ;;                       # another pass held the lock: retry after the gap
    *)  S_NEXT_FULL=$((EPOCHSECONDS + CHECK_RETRY)) S_FULL_WHY="retry after a failed check" ;;
  esac
}

listen_main() {
  : "${TRIGGER_MIN_GAP:=60}" "${FALLBACK_INTERVAL:=86400}" "${CHECK_RETRY:=900}" "${STREAM_IDLE_TIMEOUT:=150}"
  : "${STREAM_MAX_SECONDS:=21600}" "${RECONNECT_MIN:=5}" "${RECONNECT_MAX:=600}"
  mkdir -p "$STATE_DIR"
  S_START=$EPOCHSECONDS S_BACKOFF=$RECONNECT_MIN
  log "pqvolt-signer started: repo $REPO, workflow $SIGNER_WORKFLOW; checks at start, on ntfy triggers (at most one per ${TRIGGER_MIN_GAP}s) and every ${FALLBACK_INTERVAL}s"
  trap 'log "stopping"; disconnect; exit 0' TERM INT
  while :; do
    maybe_check
    if [ -z "$S_PID" ] && [ "$EPOCHSECONDS" -ge "$S_NEXT_CONNECT" ]; then
      connect || schedule_reconnect fail
    fi
    if [ -n "$S_PID" ]; then
      read_stream
    else
      sleep 1 & wait $! || true
    fi
  done
}

case "${1:-}" in
  --release) release_main "$2" ;;
  --pass) pass_main ;;
  --stream-secrets) stream_secrets_main ;;
  --once)
    rc=0; outer_pass || rc=$?
    if [ "$rc" -eq 75 ]; then rc=0; fi
    exit "$rc" ;;
  ""|--listen) listen_main ;;
  *) echo "usage: signer.sh [--listen | --once]" >&2; exit 2 ;;
esac
