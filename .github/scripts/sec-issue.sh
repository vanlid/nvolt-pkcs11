#!/usr/bin/env bash
# Open / update / auto-close ONE tracking issue per finding.
#
# usage: sec-issue.sh LABEL TITLE BODY_FILE   # BODY_FILE non-empty => finding present
#        sec-issue.sh LABEL TITLE ""          # (or empty file)    => resolved
#
# - finding present, open issue with the exact TITLE+LABEL exists -> body replaced
#   (no new issue, no comment spam unless the body changed)
# - finding present, none open -> label created if missing, issue created
# - finding absent, open issue exists -> closed with a comment
# - finding absent, none open -> quiet no-op
# Needs GH_TOKEN and GITHUB_REPOSITORY (set by Actions). TITLE/LABEL are passed as
# argv from env vars by the workflow, never spliced into a shell via ${{ }}.
set -euo pipefail
label="${1:?label}"; title="${2:?title}"; body_file="${3:-}"

num=$(gh issue list --state open --label "$label" --limit 200 --json number,title \
  | jq -r --arg t "$title" '[.[] | select(.title == $t) | .number][0] // empty')

if [[ -n "$body_file" && -s "$body_file" ]]; then
  if [[ -n "$num" ]]; then
    gh issue edit "$num" --body-file "$body_file"
    echo "Updated issue #$num: $title"
  else
    gh label create "$label" --color D93F0B --description "Automated security / maintenance findings" 2>/dev/null || true
    gh issue create --title "$title" --label "$label" --body-file "$body_file"
  fi
elif [[ -n "$num" ]]; then
  gh issue close "$num" --comment "Resolved: the latest scheduled run no longer reports this finding."
  echo "Closed issue #$num: $title"
else
  echo "Clean, nothing open: $title"
fi
