#!/usr/bin/env bash
# pqvolt-signer: signs attested release APKs (pull model; see ../README.md).
#
#   signer.sh            loop: one pass every $INTERVAL seconds (the service)
#   signer.sh --once     one pass, then exit (tests, manual runs)
#
# Internal modes (started by the script itself):
#   --pass               one pass, already inside `pqvolt run -p $SECRETS_PROJECT`
#   --release <tag>      handle one release (own process, so a failure in one
#                        release never blocks the others and `set -e` holds)
#
# Exit codes of --release: 0 done/nothing to do, 3 refused (alert sent),
# 4 error (alert sent). Anything else is alerted by the pass.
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

# ntfy <title> <priority> <tags> <message>. The topic is a secret: it goes to
# curl through a config file on a pipe, never on a command line or in a log.
ntfy() {
  if [ -z "${NTFY_TOPIC:-}" ]; then
    log "ntfy: NTFY_TOPIC not set, notification not sent: $1"
    return 0
  fi
  if ! printf '%s' "$4" | curl -fsS -m 30 --retry 2 -o /dev/null \
      -H "Title: $1" -H "Priority: $2" -H "Tags: $3" --data-binary @- \
      -K <(printf 'url = "%s/%s"\n' "${NTFY_SERVER%/}" "$NTFY_TOPIC"); then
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
  # tag/w/sha are global on purpose: the EXIT trap and update_sums use them.
  tag=$1
  local rel got prerelease=""
  refuse() { alert "$tag" "pqvolt signer REFUSED $tag" "$1"; exit 3; }
  # Unexpected failure: alert once (from the main shell, not from a $(...)), exit 4.
  trap 'rc=$?; if [ "$BASH_SUBSHELL" -eq 0 ]; then alert "$tag" "pqvolt signer error ($tag)" "line $LINENO: $BASH_COMMAND (exit $rc), see container logs"; fi; exit 4' ERR

  [[ $tag =~ $TAG_REGEX ]] || refuse "tag '$tag' does not match $TAG_REGEX"
  umask 077
  mkdir -p "$STATE_DIR/done"
  w=$(mktemp -d "$WORK_DIR/release.XXXXXX")
  trap 'rm -rf "$w"' EXIT

  rel=$(gh api "repos/$REPO/releases/tags/$tag")
  [ "$(jq -r '.tag_name' <<<"$rel")" = "$tag" ] || refuse "GitHub returned a different release for $tag"
  [ "$(jq -r '.draft' <<<"$rel")" = false ] || { log "$tag: draft, skipped"; return 0; }
  # rc releases are GitHub prereleases (v1.0.25.2-rc1) and are signed too.
  if [ "$(jq -r '.prerelease' <<<"$rel")" = true ]; then prerelease=" (prerelease)"; fi
  has() { jq -e --arg n "$1" 'any(.assets[]; .name == $n)' <<<"$rel" >/dev/null; }
  has "$UNSIGNED_ASSET" || { log "$tag: no $UNSIGNED_ASSET, skipped"; return 0; }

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
  if ! gh attestation verify "$apk" --repo "$REPO" \
       --signer-workflow "$REPO/$SIGNER_WORKFLOW" --source-ref "refs/tags/$tag" \
       --deny-self-hosted-runners --format json >"$w/att.json" 2>"$w/att.err"; then
    sed 's/^/  gh: /' "$w/att.err"
    refuse "attestation verification failed for $UNSIGNED_ASSET ($usha): $(tr '\n' ' ' <"$w/att.err" | cut -c1-300)"
  fi
  # Defense in depth on gh's JSON (fails closed if the format ever changes).
  if ! jq -e --arg ref "refs/tags/$tag" --arg repo "https://github.com/$REPO" \
        --arg wf "https://github.com/$REPO/$SIGNER_WORKFLOW@refs/tags/$tag" --arg sha "$usha" '
        length > 0 and all(.[]; .verificationResult as $v | $v.signature.certificate as $c |
          $c.sourceRepositoryRef == $ref and $c.sourceRepositoryURI == $repo and
          $c.buildSignerURI == $wf and $c.runnerEnvironment == "github-hosted" and
          any($v.statement.subject[]; .digest.sha256 == $sha))' "$w/att.json" >/dev/null; then
    refuse "attestation for $UNSIGNED_ASSET ($usha) does not name $REPO/$SIGNER_WORKFLOW@refs/tags/$tag on a GitHub-hosted runner"
  fi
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
    return 0
  fi

  log "$tag: attestation OK ($REPO/$SIGNER_WORKFLOW@refs/tags/$tag), unsigned sha256 $usha"

  # Sign: the keystore exists only inside this pqvolt run (sign-apk.sh), which
  # sees neither the GitHub token nor the ntfy topic.
  log "$tag: signing (pqvolt run -p $SIGNING_PROJECT)"
  env -u GH_TOKEN -u GITHUB_TOKEN -u NTFY_TOPIC \
    pqvolt run -q -p "$SIGNING_PROJECT" -- "$BIN/sign-apk.sh" "$apk" "$w/new/$SIGNED_ASSET"
  got=$(cert_of "$w/new/$SIGNED_ASSET") || refuse "signed APK does not verify"
  [ "$got" = "$EXPECTED_CERT" ] || refuse "signed APK has an unexpected certificate $got (expected $EXPECTED_CERT); not uploaded"
  zipalign -c -P 16 4 "$w/new/$SIGNED_ASSET" >/dev/null || refuse "signed APK is not 16 KB page aligned"
  sha=$(sha256 "$w/new/$SIGNED_ASSET")

  gh release upload "$tag" "$w/new/$SIGNED_ASSET" -R "$REPO" --clobber
  log "$tag: uploaded $SIGNED_ASSET ($sha)"
  update_sums
  mark_done
  log "$tag: done"
  ntfy "pqvolt $tag signed" default white_check_mark,android "pqvolt $tag$prerelease signed: $SIGNED_ASSET sha256 $sha"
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
  mkdir -p "$STATE_DIR/done"
  local list tag unsigned signed rc n=0
  if ! list=$(gh api --paginate "repos/$REPO/releases?per_page=100" | jq -rs \
       --arg u "$UNSIGNED_ASSET" --arg s "$SIGNED_ASSET" '
       add // [] | .[] | select(.draft | not) | select(.tag_name | startswith("v")) |
       [.tag_name, (any(.assets[]; .name == $u)), (any(.assets[]; .name == $s))] | @tsv'); then
    alert "list" "pqvolt signer error" "listing releases of $REPO failed, see container logs"
    return 1
  fi
  while IFS=$'\t' read -r tag unsigned signed; do
    [ -n "$tag" ] && [ "$unsigned" = true ] || continue
    if [ "$signed" = true ] && [ -e "$STATE_DIR/done/$tag" ]; then
      check_done "$tag" && continue
      log "$tag: $SUMS_ASSET no longer lists the signed sha256 recorded when it was done; checking it again"
      rm -f "$STATE_DIR/done/$tag"
    fi
    n=$((n + 1))
    rc=0
    "$SELF" --release "$tag" || rc=$?
    case $rc in
      0|3|4) ;;
      *) alert "$tag" "pqvolt signer error ($tag)" "release handler exited $rc, see container logs" ;;
    esac
  done <<<"$list"
  log "pass done ($n release(s) needed work)"
  date +%s >"$STATE_DIR/heartbeat"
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
    return 0
  fi
  local rc=0
  refresh_vault
  pqvolt run -q -p "$SECRETS_PROJECT" -- "$SELF" --pass || rc=$?
  [ "$rc" -eq 0 ] || log "pass failed (exit $rc)"
  exec 9>&-
  return "$rc"
}

case "${1:-}" in
  --release) release_main "$2" ;;
  --pass) pass_main ;;
  --once) outer_pass ;;
  "")
    log "pqvolt-signer started: repo $REPO, workflow $SIGNER_WORKFLOW, every ${INTERVAL}s"
    trap 'log "stopping"; exit 0' TERM INT
    while :; do
      outer_pass || true
      sleep "$INTERVAL" & wait $! || true
    done ;;
  *) echo "usage: signer.sh [--once]" >&2; exit 2 ;;
esac
