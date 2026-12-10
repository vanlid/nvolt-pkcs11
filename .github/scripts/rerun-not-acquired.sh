#!/usr/bin/env bash
# rerun-not-acquired.sh: retry-not-acquired.yml (25.3 item "Mac overflow for
# macOS CI jobs", amendment 2026-12-06). GitHub cancels a job that no hosted
# runner picks up (~15 min) with the annotation "The job was not acquired by
# Runner of type hosted even after multiple attempts" (seen on macOS arm64 and
# Intel queues). This re-runs the failed jobs of such a run, a bounded number
# of times, and does nothing for any other failure.
#
# Env (all from the workflow_run event / the workflow, never from branch
# names, titles or other user-controlled text):
#   REPO          owner/name (github.repository)
#   RUN_ID        the completed run (numeric)
#   RUN_ATTEMPT   its attempt number (numeric)
#   MAX_ATTEMPTS  re-run only while RUN_ATTEMPT < MAX_ATTEMPTS (default 3:
#                 at most 3 attempts in total, i.e. 2 automatic re-runs)
#   GH_TOKEN      token with actions: write (re-run)
#   DRY_RUN=1     print the decision, do not re-run (tests)
#
# Acts when at least ONE failed/cancelled job of that attempt carries an
# annotation containing "was not acquired by Runner": then `gh run rerun
# --failed` (GitHub re-runs the failed and cancelled jobs and what depends on
# them; e.g. release.yml's publish gate, which failed BECAUSE a smoke job was
# never run, is re-run with it). A run whose failures are all real failures,
# or a run cancelled by concurrency, is left alone, and so is a run that a
# newer run of the same workflow, branch and event superseded (re-running it
# would cancel the newer run through the concurrency group).
#
# Output: one line "decision: rerun|skip (<reason>)". Exit 0 for both; exit 1
# when the GitHub API could not be read (never "skip" on a lookup failure).
set -euo pipefail

NEEDLE="was not acquired by Runner"
MAX_ATTEMPTS=${MAX_ATTEMPTS:-3}

die() { echo "::error title=retry-not-acquired::$*" >&2; exit 1; }
decide() { echo "decision: $1 ($2)"; }

[[ ${REPO:-} =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "REPO '${REPO:-}' is not owner/name"
[[ ${RUN_ID:-} =~ ^[0-9]{1,20}$ ]] || die "RUN_ID '${RUN_ID:-}' is not a number"
[[ ${RUN_ATTEMPT:-} =~ ^[0-9]{1,4}$ ]] || die "RUN_ATTEMPT '${RUN_ATTEMPT:-}' is not a number"
[[ $MAX_ATTEMPTS =~ ^[0-9]{1,2}$ ]] || die "MAX_ATTEMPTS '$MAX_ATTEMPTS' is not a number"

if [ "$RUN_ATTEMPT" -ge "$MAX_ATTEMPTS" ]; then
  decide skip "attempt $RUN_ATTEMPT of at most $MAX_ATTEMPTS"
  exit 0
fi

# Failed/cancelled jobs of THIS attempt: "<job id> <check run url>" lines.
jobs=$(gh api --paginate "repos/$REPO/actions/runs/$RUN_ID/attempts/$RUN_ATTEMPT/jobs?per_page=100" \
  --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "cancelled") | "\(.id) \(.check_run_url)"') ||
  die "could not list the jobs of run $RUN_ID attempt $RUN_ATTEMPT"

hit=""
n=0
while read -r id url; do
  [ -n "${id:-}" ] || continue
  n=$((n + 1))
  # The check run id is the last path element of check_run_url (numeric only).
  cr=${url##*/}
  [[ $cr =~ ^[0-9]{1,20}$ ]] || die "job $id: unexpected check_run_url"
  msgs=$(gh api --paginate "repos/$REPO/check-runs/$cr/annotations?per_page=100" --jq '.[].message') ||
    die "could not read the annotations of job $id (check run $cr)"
  if grep -qF "$NEEDLE" <<<"$msgs"; then
    hit="$hit $id"
  fi
done <<<"$jobs"

if [ -z "$hit" ]; then
  decide skip "$n failed/cancelled job(s), none with \"$NEEDLE\""
  exit 0
fi

# Superseded runs are left alone: a newer run of the same workflow, branch and
# event exists (e.g. a newer develop push). Re-running the old one would join
# the same concurrency group (cancel-in-progress on develop and in CI) and
# cancel the newer run, and on develop publish an older dev build over it.
# Branch from the API (never from the event payload), URL-encoded by jq.
meta=$(gh api "repos/$REPO/actions/runs/$RUN_ID" \
  --jq '"\(.workflow_id) \(.event) \((.head_branch // "") | @uri)"') ||
  die "could not read run $RUN_ID"
read -r wf ev br <<<"$meta"
[[ ${wf:-} =~ ^[0-9]{1,20}$ ]] || die "run $RUN_ID: unexpected workflow id"
[[ ${ev:-} =~ ^[a-z_]{1,40}$ ]] || die "run $RUN_ID: unexpected event"
if [ -n "${br:-}" ]; then
  [[ $br =~ ^[A-Za-z0-9%._~-]+$ ]] || die "run $RUN_ID: unexpected branch encoding"
  newest=$(gh api "repos/$REPO/actions/workflows/$wf/runs?branch=$br&event=$ev&per_page=1" \
    --jq '.workflow_runs[0].id // empty') ||
    die "could not list the runs of workflow $wf"
  if [ -n "$newest" ] && [ "$newest" != "$RUN_ID" ]; then
    decide skip "superseded by run $newest (same workflow, branch and event)"
    exit 0
  fi
fi

reason="job(s)$hit not acquired by a runner; attempt $RUN_ATTEMPT of at most $MAX_ATTEMPTS"
if [ "${DRY_RUN:-}" = 1 ]; then
  decide rerun "$reason (dry run)"
  exit 0
fi
gh run rerun "$RUN_ID" --failed -R "$REPO" || die "gh run rerun $RUN_ID --failed failed"
decide rerun "$reason"
