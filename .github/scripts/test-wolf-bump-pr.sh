#!/usr/bin/env bash
# Fixture test for .github/scripts/wolf-bump-pr.sh: a local bare git remote
# and a fake gh (PRs/issues/labels as files; no network).
# Run: .github/scripts/test-wolf-bump-pr.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/wolf-bump-pr.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh. State in $FAKE_GH: prs (lines "<head> <STATE> <number>"), created.log
# (gh pr create argv), labels.log, issues.log.
set -euo pipefail
D=$FAKE_GH
case "$1 $2" in
  "pr list")
    head=""; shift 2
    while [ $# -gt 0 ]; do case $1 in --head) head=$2; shift 2;; *) shift;; esac; done
    awk -v h="$head" '$1 == h {print $2, $3}' "$D/prs" ;;
  "pr create")
    shift 2; printf '%s\n' "$*" >>"$D/created.log"
    : >"$D/last-args"; for a in "$@"; do printf '%s\n' "$a" >>"$D/last-args"; done
    echo "https://github.com/pqvolt/pqvolt/pull/99" ;;
  "label create") echo "$3" >>"$D/labels.log" ;;
  "issue list") echo "[]" ;;
  "issue create")
    shift 2; t="" b=""
    while [ $# -gt 0 ]; do case $1 in --title) t=$2; shift 2;; --body-file) b=$2; shift 2;; *) shift;; esac; done
    { echo "TITLE $t"; cat "$b"; } >>"$D/issues.log" ;;
  *) echo "fake gh: unsupported $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" GH_TOKEN=x FAKE_GH="$tmp/gh"

git init -q --bare "$tmp/remote.git"
work="$tmp/work"
git init -q "$work"
(
  cd "$work"
  git config user.name t; git config user.email t@example.invalid; git config commit.gpgsign false
  git remote add origin "$tmp/remote.git"
  echo base >f; git add f; git commit -qm base
  git push -q origin HEAD:refs/heads/develop
)
base=$(git -C "$work" rev-parse HEAD)
B=ci-bump-wolf-pins-v5.9.6-stable-v4.2.0-v2.2.0-stable
echo body >"$tmp/body.md"
: >"$tmp/novulns"
# shellcheck disable=SC2016 # literal backticks (markdown)
printf '### wolfSSL `v5.9.6-stable` release notes: Vulnerabilities\n\n* CVE-2026-0001 x\n' >"$tmp/vulns"

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }

reset() { # fresh gh state + a new local commit on the bump branch
  rm -rf "$FAKE_GH"; mkdir -p "$FAKE_GH"; : >"$FAKE_GH/prs"
  (cd "$work" && git checkout -q -B "$B" "$base" && echo "$1" >>f && git commit -qam "bump $1")
}
run() { (cd "$work" && "$script" "$@") >"$tmp/out" 2>&1; }
remote_head() { git --git-dir="$tmp/remote.git" rev-parse -q --verify "refs/heads/$B" || true; }
local_head() { git -C "$work" rev-parse HEAD; }

# 1. plain bump, no vulnerabilities: push + PR into develop, no label, no issue.
reset one
run "$B" develop "$tmp/body.md" "$tmp/novulns"
check "plain: pushed" test "$(remote_head)" = "$(local_head)"
check "plain: PR base develop" grep -q -- "--base develop --head $B" "$FAKE_GH/created.log"
check "plain: normal title" grep -qx "chore(pkcs11): bump wolfSSL/wolfTPM/wolfPKCS11 pins" "$FAKE_GH/last-args"
check "plain: no security label" bash -c "! grep -qx security '$FAKE_GH/last-args'"
check "plain: no issue" test ! -e "$FAKE_GH/issues.log"

# 2. leftover remote branch (from 1, not an ancestor of the new commit), no PR:
#    force-updated and reused.
reset two
run "$B" develop "$tmp/body.md" "$tmp/novulns"
check "leftover branch: force-updated" test "$(remote_head)" = "$(local_head)"
check "leftover branch: PR opened" test -s "$FAKE_GH/created.log"
check "leftover branch: said so" grep -q "exists without a PR; force-updating" "$tmp/out"

# 3. open PR for the branch: no push, no PR.
reset three
echo "$B OPEN 42" >"$FAKE_GH/prs"
before=$(remote_head)
run "$B" develop "$tmp/body.md" "$tmp/vulns"
check "open PR: no-op" grep -q "PR #42 already open" "$tmp/out"
check "open PR: not pushed" test "$(remote_head)" = "$before"
check "open PR: no new PR" test ! -e "$FAKE_GH/created.log"

# 4. closed PR: no-op with a notice (a human closed it).
reset four
echo "$B CLOSED 41" >"$FAKE_GH/prs"
run "$B" develop "$tmp/body.md" "$tmp/novulns"
check "closed PR: notice" grep -q "::notice" "$tmp/out"
check "closed PR: no new PR" test ! -e "$FAKE_GH/created.log"

# 5. merged PR for another branch does not matter; security bump.
reset five
echo "ci-bump-wolf-pins-other MERGED 40" >"$FAKE_GH/prs"
run "$B" develop "$tmp/body.md" "$tmp/vulns"
check "security: SECURITY title" grep -qx "SECURITY: chore(pkcs11): bump wolfSSL/wolfTPM/wolfPKCS11 pins" "$FAKE_GH/last-args"
check "security: label on the PR" grep -qx security "$FAKE_GH/last-args"
check "security: label created" grep -qx security "$FAKE_GH/labels.log"
check "security: issue opened" grep -q "^TITLE SECURITY: wolf release with vulnerabilities ($B)" "$FAKE_GH/issues.log"
check "security: issue links the PR" grep -q "pull/99" "$FAKE_GH/issues.log"
check "security: issue lists the CVE" grep -q "CVE-2026-0001" "$FAKE_GH/issues.log"

# 6. refusals: a branch that is not the bot's, usage.
rc=0; (cd "$work" && "$script" develop develop "$tmp/body.md" "$tmp/novulns") >/dev/null 2>&1 || rc=$?
check "refuses to force-push another branch" test "$rc" -eq 1
rc=0; "$script" a b >/dev/null 2>&1 || rc=$?
check "usage error exits 2" test "$rc" -eq 2

echo "wolf-bump-pr tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
