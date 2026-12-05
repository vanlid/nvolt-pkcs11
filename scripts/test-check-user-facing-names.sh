#!/usr/bin/env bash
# Fixture test for scripts/check-user-facing-names.sh (rc2 item 28 E).
# Builds small repository trees in a temp dir and checks the exit code and
# output for passing and failing cases. Run: scripts/test-check-user-facing-names.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check="$here/check-user-facing-names.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

# mktree NAME: a minimal clean tree (pqvolt text, allowed nvolt names, nvolt in
# places that are not scanned) with an allowlist; prints its path.
mktree() {
	local d="$tmp/$1"
	mkdir -p "$d/internal/cli" "$d/internal/cli/testdata" "$d/scripts" "$d/mobile" \
		"$d/docs/superpowers/notes" "$d/.github/workflows"
	cat >"$d/internal/cli/root.go" <<'EOF'
package cli

// Package comment naming nvolt is not user-facing.
const short = "pqvolt keeps your secrets" // trailing comment: nvolt
const dir = ".nvolt"                      // vault dir
const env = "NVOLT_CONFIG"
var NvoltDir = dir
const alias = "the nvolt command name is kept as an alias of pqvolt"
EOF
	printf 'package cli\nconst x = "nvolt in a test"\n' >"$d/internal/cli/root_test.go"
	printf 'nvolt fixture data\n' >"$d/internal/cli/testdata/f.txt"
	printf '#!/bin/sh\necho "nvolt dev script"\n' >"$d/scripts/dev.sh"
	printf 'nvolt app\n' >"$d/mobile/App.swift"
	printf 'nvolt design note\n' >"$d/docs/superpowers/notes/n.md"
	cat >"$d/install.sh" <<'EOF'
#!/bin/sh
# installs pqvolt and the nvolt alias
ALIAS_NAME="nvolt"   # the alias
echo "pqvolt installed"
EOF
	cat >"$d/.github/workflows/ci.yml" <<'EOF'
name: CI
jobs:
  test:
    # nvolt in a YAML comment
    steps:
      - run: go build -tags "pkcs11 nvolt_dev" ./...
EOF
# shellcheck disable=SC2016 # literal backquotes in fixture text
	printf '# Runbook\n\nRun `pqvolt init`.\n' >"$d/docs/runbook.md"
	mkdir -p "$d/scripts"
	cat >"$d/scripts/user-facing-names.allow" <<'EOF'
# fixture allowlist
** :: \.nvolt :: vault dir
** :: NVOLT_[A-Z0-9_]* :: env vars
**.go :: Nvolt[A-Z][A-Za-z0-9]* :: Go identifiers
internal/cli/root.go :: the nvolt command name is kept as an alias :: alias
install.sh :: ALIAS_NAME="nvolt" :: alias
.github/workflows/*.yml :: nvolt_dev :: build tag
EOF
	echo "$d"
}

# expect CODE DESC DIR [GREP...]: exit code, and each GREP must be in the output.
expect() {
	local want=$1 desc=$2 d=$3 got=0 g
	shift 3
	"$check" --root "$d" >"$tmp/out.log" 2>&1 || got=$?
	local ok=1
	[ "$got" -eq "$want" ] || ok=0
	for g in "$@"; do
		grep -qF -- "$g" "$tmp/out.log" || ok=0
	done
	if [ "$ok" -eq 1 ]; then
		echo "PASS: $desc (exit $got)"
		pass=$((pass + 1))
	else
		echo "FAIL: $desc (want exit $want and $*, got exit $got)"
		sed 's/^/    /' "$tmp/out.log"
		fail=$((fail + 1))
	fi
}

d=$(mktree clean)
expect 0 "clean tree: allowed names, comments, tests, testdata, scripts, mobile, notes skipped" "$d" "OK (4 files scanned)"

d=$(mktree go-string)
printf 'const hint = "run nvolt init first"\n' >>"$d/internal/cli/root.go"
expect 1 "new nvolt in a Go string" "$d" "NEW internal/cli/root.go:9: const hint = \"run nvolt init first\"" "1 line(s)"

d=$(mktree go-raw)
# shellcheck disable=SC2016 # literal backquotes in fixture text
printf 'const long = `Usage:\n  Nvolt init\n`\n' >>"$d/internal/cli/root.go"
expect 1 "new Nvolt (other case) inside a raw help string" "$d" "NEW internal/cli/root.go:10: Nvolt init"

d=$(mktree shell-msg)
printf 'echo "nvolt installed" # says nvolt\n' >>"$d/install.sh"
expect 1 "new nvolt in install.sh output (trailing comment does not hide it)" "$d" "NEW install.sh:5:"

d=$(mktree md)
# shellcheck disable=SC2016 # literal backquotes in fixture text
printf 'Then run `nvolt pull`.\n' >>"$d/docs/runbook.md"
expect 1 "new nvolt in a Markdown doc" "$d" "NEW docs/runbook.md:4: Then run \`nvolt pull\`."

d=$(mktree wrong-path)
printf 'ALIAS_NAME="nvolt"\n' >"$d/Makefile"
expect 1 "an allowlist entry covers only its own path" "$d" "NEW Makefile:1: ALIAS_NAME=\"nvolt\""

d=$(mktree yaml)
printf '      - name: Build nvolt\n' >>"$d/.github/workflows/ci.yml"
expect 1 "new nvolt in a workflow step name" "$d" "NEW .github/workflows/ci.yml:7: - name: Build nvolt"

d=$(mktree unused)
printf 'Makefile :: never-there :: unused entry\n' >>"$d/scripts/user-facing-names.allow"
expect 0 "an unused allowlist entry only warns" "$d" "warning: allowlist entry never matched"

d=$(mktree bad-allow)
printf 'install.sh :: no reason here\n' >>"$d/scripts/user-facing-names.allow"
expect 2 "malformed allowlist line is an error" "$d" "ALLOWLIST-ERROR"

# Deterministic: same output twice, sorted by path.
d=$(mktree order)
printf 'const a = "nvolt a"\n' >>"$d/internal/cli/root.go"
printf 'nvolt b\n' >>"$d/docs/runbook.md"
"$check" --root "$d" >"$tmp/o1" 2>&1 || true
"$check" --root "$d" >"$tmp/o2" 2>&1 || true
if cmp -s "$tmp/o1" "$tmp/o2" && [ "$(grep '^NEW ' "$tmp/o1" | cut -d: -f1)" = "$(printf 'NEW docs/runbook.md\nNEW internal/cli/root.go')" ]; then
	echo "PASS: deterministic, sorted output"
	pass=$((pass + 1))
else
	echo "FAIL: output differs between runs or is not sorted"
	sed 's/^/    /' "$tmp/o1"
	fail=$((fail + 1))
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
