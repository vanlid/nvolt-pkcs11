#!/usr/bin/env bash
# Fixture test for .github/scripts/rerun-not-acquired.sh: a fake gh serves
# jobs/annotations JSON from a temp dir and logs re-runs (no network).
# Run: .github/scripts/test-rerun-not-acquired.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/rerun-not-acquired.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin" "$tmp/api"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh: `api [--paginate] <path> --jq <expr>` reads $FAKE_API/<path with / ? = & -> _>.json;
# `run rerun <id> --failed -R <repo>` is logged to $FAKE_API/reruns.log.
set -euo pipefail
echo "$*" >>"$FAKE_API/calls.log"
case "$1" in
  api)
    shift; [ "$1" != --paginate ] || shift
    path=$1; shift; jqexpr="."
    while [ $# -gt 0 ]; do case $1 in --jq) jqexpr=$2; shift 2;; *) shift;; esac; done
    f="$FAKE_API/$(printf '%s' "$path" | tr '/?=&' '____').json"
    [ -f "$f" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    jq -r "$jqexpr" "$f" ;;
  run)
    [ "$2" = rerun ] || exit 2
    [ ! -e "$FAKE_API/rerun.fail" ] || { echo "rerun failed" >&2; exit 1; }
    echo "$*" >>"$FAKE_API/reruns.log" ;;
  *) echo "fake gh: unsupported $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" FAKE_API="$tmp/api" REPO=pqvolt/pqvolt GH_TOKEN=x

key() { printf '%s' "$1" | tr '/?=&' '____'; }
# jobs RUN ATTEMPT "id:conclusion:checkrun ..."
jobs() {
  local out="[" first=1 j id c cr
  for j in $3; do
    IFS=: read -r id c cr <<<"$j"
    [ $first = 1 ] || out="$out,"; first=0
    out="$out{\"id\":$id,\"conclusion\":\"$c\",\"check_run_url\":\"https://api.github.com/repos/$REPO/check-runs/$cr\"}"
  done
  printf '{"total_count":0,"jobs":%s]}\n' "$out" >"$FAKE_API/$(key "repos/$REPO/actions/runs/$1/attempts/$2/jobs?per_page=100").json"
}
# ann CHECKRUN "message" ...
ann() {
  local cr=$1; shift
  printf '%s\n' "$@" | jq -R '{message: ., annotation_level: "failure"}' | jq -s . \
    >"$FAKE_API/$(key "repos/$REPO/check-runs/$cr/annotations?per_page=100").json"
}

# meta RUN EVENT BRANCH NEWEST: the run (workflow 77) and the newest run of
# workflow 77 for that branch (URL-encoded as the script asks for it) + event.
meta() {
  jq -n --arg e "$2" --arg b "$3" '{id: 0, workflow_id: 77, event: $e, head_branch: (if $b == "" then null else $b end)}' \
    >"$FAKE_API/$(key "repos/$REPO/actions/runs/$1").json"
  local enc; enc=$(jq -rn --arg b "$3" '$b | @uri')
  printf '{"workflow_runs":[{"id":%s}]}\n' "$4" \
    >"$FAKE_API/$(key "repos/$REPO/actions/workflows/77/runs?branch=$enc&event=$2&per_page=1").json"
}

NA="The job was not acquired by Runner of type hosted even after multiple attempts"
ann 101 "$NA"
ann 102 "Process completed with exit code 1."
ann 103 "The operation was canceled."
ann 104 "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times" "$NA"

pass=0 fail=0
# case NAME RUN ATTEMPT WANT_DECISION WANT_RERUNS [env...]
run_case() {
  local name=$1 run=$2 att=$3 want=$4 wantn=$5; shift 5
  : >"$FAKE_API/reruns.log"
  local out rc=0
  out=$(env RUN_ID="$run" RUN_ATTEMPT="$att" "$@" "$script" 2>&1) || rc=$?
  local n; n=$(wc -l <"$FAKE_API/reruns.log" | tr -d ' ')
  if [[ $out == *"decision: $want "* ]] && [ "$rc" -eq 0 ] && [ "$n" = "$wantn" ]; then
    pass=$((pass + 1)); echo "ok   $name"
  else
    fail=$((fail + 1)); echo "FAIL $name: exit $rc, reruns $n (want $wantn)"; printf '%s\n' "$out" | sed 's/^/    | /'
  fi
}
# expect_error NAME RUN ATTEMPT [env...]: exit 1, no re-run
expect_error() {
  local name=$1 run=$2 att=$3; shift 3
  : >"$FAKE_API/reruns.log"
  local rc=0
  env RUN_ID="$run" RUN_ATTEMPT="$att" "$@" "$script" >/dev/null 2>&1 || rc=$?
  if [ "$rc" -eq 1 ] && [ ! -s "$FAKE_API/reruns.log" ]; then
    pass=$((pass + 1)); echo "ok   $name"
  else
    fail=$((fail + 1)); echo "FAIL $name: exit $rc, reruns: $(cat "$FAKE_API/reruns.log")"
  fi
}

jobs 1 1 "11:cancelled:101 12:failure:102"
meta 1 push develop 1
meta 4 push v1.0.25.3-rc1 4
meta 5 workflow_dispatch feat/x 5
meta 8 pull_request feat/y 8
run_case "not acquired + the gate it caused: re-run" 1 1 rerun 1
jobs 2 1 "21:failure:102"
run_case "real failure only: skip" 2 1 skip 0
jobs 3 1 "31:cancelled:103 32:cancelled:103"
run_case "cancelled (concurrency): skip" 3 1 skip 0
jobs 4 2 "41:cancelled:104"
run_case "attempt 2 of 3, message among others: re-run" 4 2 rerun 1
jobs 5 3 "51:cancelled:101"
run_case "attempt 3 of 3: skip" 5 3 skip 0
run_case "MAX_ATTEMPTS=4 allows attempt 3" 5 3 rerun 1 MAX_ATTEMPTS=4 DRY_RUN=0
jobs 6 1 ""
run_case "no failed jobs: skip" 6 1 skip 0
run_case "dry run does not re-run" 1 1 rerun 0 DRY_RUN=1

# A newer run of the same workflow/branch/event exists: leave the old one alone
# (re-running it would cancel the newer one via the concurrency group).
jobs 9 1 "91:cancelled:101"
meta 9 push main 19
run_case "superseded by a newer run: skip" 9 1 skip 0
# No head branch (API null): no superseded check, re-run.
jobs 10 1 "101:cancelled:101"
meta 10 push "" 999
run_case "no head branch: re-run" 10 1 rerun 1
# A branch name needing URL encoding reaches the API encoded.
jobs 11 1 "111:cancelled:101"
meta 11 push 'feat/a+b' 11
run_case "branch URL-encoded: re-run" 11 1 rerun 1

# The re-run command itself.
: >"$FAKE_API/reruns.log"
RUN_ID=1 RUN_ATTEMPT=1 "$script" >/dev/null
if grep -qx "run rerun 1 --failed -R pqvolt/pqvolt" "$FAKE_API/reruns.log"; then
  pass=$((pass + 1)); echo "ok   re-run command is 'gh run rerun <id> --failed -R <repo>'"
else
  fail=$((fail + 1)); echo "FAIL re-run command: $(cat "$FAKE_API/reruns.log")"
fi

# Lookup failures never look like "skip".
expect_error "jobs list unreadable" 99 1
jobs 7 1 "71:failure:999"
expect_error "annotations unreadable" 7 1
jobs 8 1 "81:cancelled:101"
touch "$FAKE_API/rerun.fail"
expect_error "re-run fails" 8 1
rm -f "$FAKE_API/rerun.fail"
jobs 12 1 "121:cancelled:101"
expect_error "run metadata unreadable" 12 1
jobs 13 1 "131:cancelled:101"
jq -n '{workflow_id: 77, event: "push", head_branch: "gone"}' >"$FAKE_API/$(key "repos/$REPO/actions/runs/13").json"
expect_error "run list unreadable" 13 1
# Input validation.
expect_error "non-numeric run id" '1;id' 1
expect_error "non-numeric attempt" 1 'x'
expect_error "bad repo" 1 1 REPO='a/b c'

echo "rerun-not-acquired tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
