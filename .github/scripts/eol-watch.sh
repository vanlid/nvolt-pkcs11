#!/usr/bin/env bash
# eol-watch: flag unmaintained / out-of-date toolchain pins BEFORE a CVE can hit them.
#
# usage: eol-watch.sh check OUTDIR   # write one finding per OUTDIR/NNN.{label,title,body}
#        eol-watch.sh apply OUTDIR   # open/update/close GitHub issues from OUTDIR (needs gh + GH_TOKEN)
#
# Pins are read at run time from the repo files (EOL_REPO_ROOT, default: git root):
#   Go          .github/workflows/*.yml (go-version / GO_VERSION), go.mod `go` line (cycle only)
#   Gradle      mobile/android/gradle/wrapper/gradle-wrapper.properties
#   Kotlin      mobile/android/**/*.gradle.kts (org.jetbrains.kotlin.* plugin version), libs.versions.toml
#   Ubuntu      runs-on / runs_on labels in the workflows (ubuntu-latest -> UBUNTU_LATEST_CYCLE)
#   AGP + AndroidX (+ Compose BOM)   mobile/android build.gradle.kts, via Google Maven metadata
#   Go modules  go.mod direct requirements, via `go list -m -u -json`
#
# Rules (thresholds are env-tunable; recorded in the rulings ledger):
#   Products with support cycles (endoflife.date): alert when the pinned cycle is EOL, reaches
#     EOL within EOL_WARN_DAYS (90), or a newer release exists in the same cycle (patches
#     carry the security fixes). Ubuntu: EOL only (runner images self-update).
#   Latest-only components: alert when the pin is more than LAG_DAYS (180, Go modules, by release
#     time) or MAX_MINOR_LINES (1 minor line / any major line; Compose BOM: calendar months) behind.
# Findings: label `security` for EOL/patch findings, `maintenance` for lag. Title is stable
# for a given pin ("eol-watch: <thing> <version>"), so an issue closes itself when the pin moves.
#
# Test hooks (no network): EOL_API_DIR (<product>.json), EOL_MAVEN_DIR (<group>__<artifact>.xml),
# EOL_GOLIST_FILE (concatenated `go list -m -u -json` output), EOL_TODAY (YYYY-MM-DD).
# Everything fetched is data: only used for comparison and written to issue bodies (--body-file).
set -euo pipefail

mode="${1:?usage: eol-watch.sh check|apply OUTDIR}"; out="${2:?OUTDIR}"
root="${EOL_REPO_ROOT:-$(git rev-parse --show-toplevel)}"
today="${EOL_TODAY:-$(date -u +%F)}"
warn_days="${EOL_WARN_DAYS:-90}"
lag_days="${LAG_DAYS:-180}"
max_minor="${MAX_MINOR_LINES:-1}"
ubuntu_latest="${UBUNTU_LATEST_CYCLE:-24.04}"   # GitHub: ubuntu-latest == ubuntu-24.04
mkdir -p "$out"

epoch() { jq -rn --arg d "${1:0:10}" '$d | strptime("%Y-%m-%d") | mktime'; }
days_between() { echo $(( ($(epoch "$2") - $(epoch "$1")) / 86400 )); }   # from, to

# ---------------------------------------------------------------- findings
n=0
emit() { # label title body
  n=$((n + 1)); local f; f=$(printf '%s/%03d' "$out" "$n")
  printf '%s' "$1" > "$f.label"; printf '%s' "$2" > "$f.title"
  { printf '%s\n\n' "$3"; echo "Maintained automatically by \`.github/workflows/eol-watch.yml\`; closes itself once the pin no longer matches."; } > "$f.body"
}

api_json() { # product -> path of json
  if [[ -n "${EOL_API_DIR:-}" ]]; then echo "$EOL_API_DIR/$1.json"; return; fi
  local f="$out/.api-$1.json"
  if [[ ! -s "$f" ]]; then curl -fsS --retry 3 "https://endoflife.date/api/$1.json" > "$f" || { rm -f "$f"; return 1; }; fi
  echo "$f"
}

# cycle_check PRODUCT DISPLAY VERSION CYCLE PATCHCHECK(1/0) SOURCES
cycle_check() {
  local product="$1" disp="$2" ver="$3" cycle="$4" patch="$5" src="$6" json entry
  json=$(api_json "$product") || { echo "warn: endoflife.date $product unavailable, skipped" >&2; return 0; }
  entry=$(jq -c --arg c "$cycle" 'map(select(.cycle == $c))[0] // empty' "$json")
  if [[ -z "$entry" ]]; then echo "warn: $disp cycle $cycle not in endoflife.date, skipped" >&2; return 0; fi
  local eol latest reasons=()
  eol=$(jq -r '.eol' <<<"$entry"); latest=$(jq -r '.latest' <<<"$entry")
  if [[ "$eol" == "true" ]]; then reasons+=("cycle $cycle is end of life")
  elif [[ "$eol" != "false" ]]; then
    local d; d=$(days_between "$today" "$eol")
    if (( d <= 0 )); then reasons+=("cycle $cycle has been end of life since $eol")
    elif (( d <= warn_days )); then reasons+=("cycle $cycle reaches end of life on $eol (in $d days)"); fi
  fi
  if [[ "$patch" == 1 && "$latest" != "$ver" && "$(printf '%s\n%s\n' "$ver" "$latest" | sort -V | tail -n1)" == "$latest" ]]; then
    reasons+=("newer release $latest exists in the same cycle (pinned $ver)")
  fi
  (( ${#reasons[@]} )) || return 0
  local body; body="$disp is pinned at \`$ver\` (source: $src)."$'\n\n'
  local r; for r in "${reasons[@]}"; do body+="- $r"$'\n'; done
  body+=$'\n'"Data: https://endoflife.date/$product (checked $today)."
  emit security "eol-watch: $disp $ver" "$body"
}

pins=$(mktemp)   # product<TAB>version<TAB>source
add_pin() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$pins"; }

# ---- Go (workflows + go.mod)
shopt -s nullglob
for f in "$root"/.github/workflows/*.yml; do
  rel=${f#"$root"/}
  while read -r v; do [[ -n "$v" ]] && add_pin go "$v" "$rel"; done < <(
    grep -E '^[[:space:]]*(go-version|GO_VERSION):[[:space:]]*"?[0-9]+\.[0-9]+(\.[0-9]+)?"?' "$f" \
      | sed -E 's/^[^:]+:[[:space:]]*"?([0-9]+\.[0-9]+(\.[0-9]+)?)"?.*/\1/')
  while read -r v; do
    [[ -z "$v" ]] && continue
    [[ "$v" == ubuntu-latest ]] && v="ubuntu-$ubuntu_latest"
    add_pin ubuntu "${v#ubuntu-}" "$rel"
  done < <(grep -E '(runs-on|runs_on):' "$f" | grep -oE "ubuntu-(latest|[0-9]{2}\.[0-9]{2})" || true)
done
if [[ -f "$root/go.mod" ]]; then
  v=$(sed -nE 's/^go[[:space:]]+([0-9]+\.[0-9]+(\.[0-9]+)?)[[:space:]]*$/\1/p' "$root/go.mod" | head -n1)
  [[ -n "$v" ]] && add_pin go-mod "$v" go.mod
fi
# ---- Gradle
gw="$root/mobile/android/gradle/wrapper/gradle-wrapper.properties"
if [[ -f "$gw" ]]; then
  v=$(sed -nE 's#^distributionUrl=.*gradle-([0-9]+(\.[0-9]+){1,2})-(bin|all)\.zip.*#\1#p' "$gw" | head -n1)
  [[ -n "$v" ]] && add_pin gradle "$v" mobile/android/gradle/wrapper/gradle-wrapper.properties
fi
# ---- Kotlin
while IFS= read -r f; do
  rel=${f#"$root"/}
  while read -r v; do [[ -n "$v" ]] && add_pin kotlin "$v" "$rel"; done < <(
    { grep -E 'org\.jetbrains\.kotlin[A-Za-z.]*"\)?[[:space:]]*version[[:space:]]*"[0-9]' "$f" || true; } \
      | sed -E 's/.*version[[:space:]]*"([0-9][^"]*)".*/\1/'
    { grep -E '^[[:space:]]*kotlin[[:space:]]*=[[:space:]]*"[0-9]' "$f" || true; } | sed -E 's/.*"([0-9][^"]*)".*/\1/')
done < <(find "$root/mobile/android" -maxdepth 3 \( -name '*.gradle.kts' -o -name 'libs.versions.toml' \) -not -path '*/build/*' 2>/dev/null | sort)

# group pins by (product, version) -> one finding
sort -u "$pins" | awk -F'\t' '{k=$1 "\t" $2; s[k]=(k in s ? s[k] ", " $3 : $3)} END {for (k in s) print k "\t" s[k]}' | sort > "$pins.g"
while IFS=$'\t' read -r product ver src; do
  case "$product" in
    go)     cycle=$(cut -d. -f1,2 <<<"$ver"); patch=1; [[ "$ver" == *.*.* ]] || patch=0
            cycle_check go "Go" "$ver" "$cycle" "$patch" "$src" ;;
    go-mod) cycle_check go "Go (go.mod minimum)" "$ver" "$(cut -d. -f1,2 <<<"$ver")" 0 "$src" ;;
    gradle) cycle_check gradle "Gradle" "$ver" "$(cut -d. -f1 <<<"$ver")" 1 "$src" ;;
    kotlin) cycle_check kotlin "Kotlin" "$ver" "$(cut -d. -f1,2 <<<"$ver")" 1 "$src" ;;
    ubuntu) cycle_check ubuntu "CI runner Ubuntu" "$ver" "$ver" 0 "$src" ;;
  esac
done < "$pins.g"

# ---------------------------------------------------------------- latest-only: Maven (AGP, AndroidX)
maven_versions() { # group artifact -> stable versions, one per line
  local g="$1" a="$2" xml
  if [[ -n "${EOL_MAVEN_DIR:-}" ]]; then xml="$EOL_MAVEN_DIR/${g}__${a}.xml"; [[ -f "$xml" ]] || return 1
  else xml=$(mktemp); curl -fsS --retry 3 "https://dl.google.com/dl/android/maven2/${g//.//}/$a/maven-metadata.xml" > "$xml" || return 1; fi
  grep -oE '<version>[^<]+' "$xml" | sed 's/<version>//' | grep -E '^[0-9]+(\.[0-9]+)*$' || true
}
lag_check() { # group artifact pinned src
  local g="$1" a="$2" pin="$3" src="$4" stable latest
  stable=$(maven_versions "$g" "$a") || { echo "warn: maven metadata for $g:$a unavailable, skipped" >&2; return 0; }
  latest=$(sort -V <<<"$stable" | tail -n1); [[ -z "$latest" ]] && return 0
  [[ "$(printf '%s\n%s\n' "$pin" "$latest" | sort -V | tail -n1)" == "$latest" && "$pin" != "$latest" ]] || return 0
  local why=""
  if [[ "$a" == compose-bom ]]; then
    local m=$(( (${latest%%.*} - ${pin%%.*}) * 12 + 10#$(cut -d. -f2 <<<"$latest") - 10#$(cut -d. -f2 <<<"$pin") ))
    (( m * 30 > lag_days )) && why="$m months behind the latest BOM $latest (threshold $((lag_days / 30)) months)"
  else
    local pM=${pin%%.*} lM=${latest%%.*} pm lm
    pm=$(cut -d. -f2 <<<"$pin"); lm=$(cut -d. -f2 <<<"$latest"); pm=${pm:-0}; lm=${lm:-0}
    if (( lM > pM )); then why="one or more major lines behind (latest stable $latest)"
    elif (( lm - pm >= max_minor )); then why="$((lm - pm)) minor line(s) behind (latest stable $latest, threshold $max_minor)"; fi
  fi
  [[ -z "$why" ]] && return 0
  emit maintenance "eol-watch: $g:$a $pin" "\`$g:$a\` is pinned at \`$pin\` (source: $src): $why. Only the latest release line receives fixes."$'\n\n'"Data: Google Maven metadata (checked $today)."
}
while IFS= read -r f; do
  rel=${f#"$root"/}
  while read -r g a v; do [[ -n "$v" ]] && lag_check "$g" "$a" "$v" "$rel"; done < <(
    { grep -oE '"(androidx[A-Za-z0-9._-]*):[A-Za-z0-9._-]+:[0-9][0-9.]*"' "$f" || true; } | tr -d '"' | tr ':' ' ')
  while read -r v; do [[ -n "$v" ]] && lag_check com.android.tools.build gradle "$v" "$rel"; done < <(
    { grep -E 'id\("com\.android\.(application|library)"\)[[:space:]]*version[[:space:]]*"[0-9]' "$f" || true; } | sed -E 's/.*version[[:space:]]*"([0-9][^"]*)".*/\1/')
done < <(find "$root/mobile/android" -maxdepth 3 -name '*.gradle.kts' -not -path '*/build/*' 2>/dev/null | sort)

# ---------------------------------------------------------------- latest-only: Go modules
if [[ -f "$root/go.mod" ]]; then
  gl=$(mktemp)
  if [[ -n "${EOL_GOLIST_FILE:-}" ]]; then cp "$EOL_GOLIST_FILE" "$gl"
  else (cd "$root" && go list -m -u -json all 2>/dev/null) > "$gl" || echo "warn: go list -m -u failed, Go modules skipped" >&2; fi
  while IFS=$'\t' read -r p v u major t ut; do
    emit maintenance "eol-watch: Go module $p $v" "Go module \`$p\` is pinned at \`$v\` (released $t) in go.mod; latest is \`$u\` (released $ut). It is more than $lag_days days behind (or a new major path). Only the latest release receives fixes."$'\n\n'"Data: \`go list -m -u -json\` (checked $today)."
  done < <(jq -rs --argjson lag "$lag_days" '
    .[] | select((.Indirect // false) | not) | select(.Update != null and .Main != true)
    | select( (.Update.Path != .Path) or
              (((.Update.Time[0:10] | strptime("%Y-%m-%d") | mktime) - (.Time[0:10] | strptime("%Y-%m-%d") | mktime)) / 86400 > $lag) )
    | [.Path, .Version, .Update.Version, (.Update.Path != .Path | tostring), .Time[0:10], .Update.Time[0:10]] | @tsv' "$gl" 2>/dev/null)
fi

echo "eol-watch: $n finding(s)"
for f in "$out"/*.title; do [[ -f "$f" ]] && echo " - [$(cat "${f%.title}.label")] $(cat "$f")"; done

# ---------------------------------------------------------------- apply
[[ "$mode" == apply ]] || exit 0
here="$(cd "$(dirname "$0")" && pwd)"
current=$(mktemp)
for f in "$out"/*.title; do
  [[ -f "$f" ]] || continue
  b="${f%.title}"
  cat "$f" >> "$current"; echo >> "$current"
  "$here/sec-issue.sh" "$(cat "$b.label")" "$(cat "$f")" "$b.body"
done
# Auto-close issues of findings that disappeared.
for label in security maintenance; do
  gh issue list --state open --label "$label" --limit 200 --json number,title \
    | jq -r '.[] | select(.title | startswith("eol-watch: ")) | [.number, .title] | @tsv' \
    | while IFS=$'\t' read -r num title; do
        grep -qxF -- "$title" "$current" || { gh issue close "$num" --comment "Resolved: the latest eol-watch run no longer reports this finding."; echo "Closed #$num: $title"; }
      done
done
