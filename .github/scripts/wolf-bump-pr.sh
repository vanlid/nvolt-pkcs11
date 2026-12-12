#!/usr/bin/env bash
# wolf-bump-pr.sh: push the wolf pin bump branch and open its PR
# (track-releases.yml, wolf-track job; 25.3 items a-c, ledger
# "25.3 items: wolf security tracking and dependency updates").
#
# usage: wolf-bump-pr.sh BRANCH BASE BODY_FILE VULNS_FILE
#   BRANCH      the bump branch, already committed locally (HEAD)
#   BASE        the PR base (develop: "rc on develop, stable on dist")
#   BODY_FILE   the PR body (markdown)
#   VULNS_FILE  the "Vulnerabilities" sections of the new releases (from
#               wolf-vulns.sh); non-empty = the bump is security-relevant
#
# Order:
#   1. An open PR for BRANCH exists -> no-op (also no new push).
#   2. A closed PR for BRANCH exists (someone closed it) -> no-op with a
#      notice: a human decided; the branch is left as it is.
#   3. Otherwise push BRANCH with --force: a leftover remote branch without a
#      PR (the 2026-12-07/08 runs failed on one: push rejected) is reused.
#      Only this bot's ci-bump-wolf-pins-* branches are ever force-pushed.
#   4. Open the PR against BASE. Security-relevant: title "SECURITY: ...",
#      label `security`, and an issue (label `security`) that links the PR, so
#      it notifies; the issue is updated instead of duplicated on later runs.
#
# Needs GH_TOKEN (contents + pull-requests + issues write) and a git remote
# `origin`. Every untrusted text (release notes) arrives in files and leaves
# via --body-file only. Exit 0 ok/no-op, 1 error, 2 usage.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 BRANCH BASE BODY_FILE VULNS_FILE" >&2
  exit 2
fi
branch=$1 base=$2 body=$3 vulns=$4
[[ $branch =~ ^ci-bump-wolf-pins-[A-Za-z0-9._-]+$ ]] || { echo "wolf-bump-pr: refusing branch '$branch'" >&2; exit 1; }
[[ $base =~ ^[A-Za-z0-9._/-]+$ ]] || { echo "wolf-bump-pr: bad base '$base'" >&2; exit 1; }
[ -f "$body" ] || { echo "wolf-bump-pr: no body file" >&2; exit 1; }

title="chore(pkcs11): bump wolfSSL/wolfTPM/wolfPKCS11 pins"
security=false
if [ -s "$vulns" ]; then
  security=true
  title="SECURITY: $title"
fi

# PRs for this exact head branch, any state: "<state> <number>" lines.
prs=$(gh pr list --head "$branch" --state all --json number,state --jq '.[] | "\(.state) \(.number)"')
if grep -q '^OPEN ' <<<"$prs"; then
  echo "wolf-bump-pr: PR #$(awk '$1 == "OPEN" {print $2; exit}' <<<"$prs") already open for $branch, no-op"
  exit 0
fi
if grep -q '^CLOSED ' <<<"$prs"; then
  echo "::notice title=wolf-track::a PR for $branch was closed without merging; not reopening (delete the branch or bump by hand)"
  exit 0
fi

if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  echo "wolf-bump-pr: remote branch $branch exists without a PR; force-updating it"
fi
git push --force origin "HEAD:refs/heads/$branch"

args=(--base "$base" --head "$branch" --title "$title" --body-file "$body")
if [ "$security" = true ]; then
  gh label create security --color D93F0B --description "Automated security / maintenance findings" >/dev/null 2>&1 || true
  args+=(--label security)
fi
url=$(gh pr create "${args[@]}")
echo "wolf-bump-pr: opened $url"

if [ "$security" = true ]; then
  issue_body=$(mktemp)
  {
    echo "A wolfSSL/wolfTPM/wolfPKCS11 release with listed vulnerabilities is out; the pin bump is $url (base \`$base\`)."
    echo
    echo "Review, merge, and cut a release so users get the fixed modules."
    echo
    cat "$vulns"
  } >"$issue_body"
  # One issue per bump branch: a later run updates it instead of adding one.
  "$(dirname "$0")/sec-issue.sh" security "SECURITY: wolf release with vulnerabilities ($branch)" "$issue_body"
fi
