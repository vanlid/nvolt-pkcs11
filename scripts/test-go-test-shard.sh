#!/usr/bin/env bash
# Fixture test for scripts/go-test-shard.sh (rc2 CI speed): a temp Go module
# with a "cli" package (tests, an example, a fuzz seed test, a -tags pkcs11
# test) and another package. Runs every shard with -v and asserts, from the
# tests that actually RAN, that shards 1..N together run every listed test
# exactly once (plain and -tags pkcs11), that `rest` runs the other packages
# only, and that bad arguments are refused.
# Run: scripts/test-go-test-shard.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
shard="$here/go-test-shard.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-go-test-shard.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

printf 'module example.com/shardfix\n\ngo 1.21\n' >go.mod
mkdir -p cli other
cat >cli/cli.go <<'EOF'
package cli

func Hello() string { return "hello" }
EOF
{
	echo 'package cli'
	echo 'import ("fmt"; "testing")'
	for t in Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu; do
		echo "func Test$t(t *testing.T) { t.Run(\"sub\", func(t *testing.T) {}) }"
	done
	printf 'func ExampleHello() {\n\tfmt.Println(Hello())\n\t// Output: hello\n}\n'
	echo 'func FuzzSeed(f *testing.F) { f.Add(1); f.Fuzz(func(t *testing.T, n int) {}) }'
} >cli/cli_test.go
printf '//go:build pkcs11\n\npackage cli\n\nimport "testing"\n\nfunc TestTaggedOnly(t *testing.T) {}\n' >cli/tagged_test.go
printf 'package other\n\nimport "testing"\n\nfunc TestOther(t *testing.T) {}\n' >other/other_test.go

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# ran K/N -> top-level names that ran (=== RUN without a slash)
ran() { SHARD_PKG=./cli bash "$shard" "$1" -count=1 -v 2>&1 | sed -n 's/^=== RUN   \([^/]*\)$/\1/p'; }

# cover NAME N [TAGS]: union of the shards' RUN lines == go test -list, no dups.
cover() {
	local name=$1 n=$2 want got k
	export GO_TEST_TAGS=${3:-}
	want=$(go test ${GO_TEST_TAGS:+-tags "$GO_TEST_TAGS"} -list '.*' ./cli | grep -v '^ok' | LC_ALL=C sort)
	got=$(for k in $(seq 1 "$n"); do ran "$k/$n"; done | LC_ALL=C sort)
	if [ "$got" = "$want" ] && [ -z "$(printf '%s\n' "$got" | uniq -d)" ]; then
		ok "$name ($(printf '%s\n' "$want" | grep -c .) tests)"
	else
		bad "$name: ran '$(tr '\n' ' ' <<<"$got")' want '$(tr '\n' ' ' <<<"$want")'"
	fi
	unset GO_TEST_TAGS
}
cover plain-3 3
cover plain-4 4
cover plain-1 1
cover tagged-4 4 pkcs11
cover more-shards-than-tests 20

# The tagged test runs only in the tagged build.
if grep -qx TestTaggedOnly <<<"$(ran 1/1)"; then bad untagged-has-tagged; else ok untagged-has-no-tagged-test; fi

# The example's output is still checked: a wrong Output fails its shard.
sed -i.bak 's|// Output: hello|// Output: nope|' cli/cli_test.go
k=$(for k in 1 2 3; do if grep -qx ExampleHello <<<"$(ran "$k/3")"; then echo "$k"; fi; done)
[ -n "$k" ] || bad "example-not-in-any-shard"
if SHARD_PKG=./cli bash "$shard" "$k/3" -count=1 >/dev/null 2>&1; then bad example-output-checked; else ok example-output-checked; fi
mv cli/cli_test.go.bak cli/cli_test.go

# rest = every package but the sharded one.
out=$(SHARD_PKG=./cli bash "$shard" rest -count=1 -v 2>&1)
if grep -qx '=== RUN   TestOther' <<<"$out" && ! grep -q 'TestAlpha' <<<"$out"; then
	ok rest
else
	bad "rest: $out"
fi

# check mode and argument validation.
if SHARD_PKG=./cli bash "$shard" check 4 >/dev/null; then ok check; else bad check; fi
for a in 0/3 4/3 x/3 3/0 1/ check bogus; do
	if SHARD_PKG=./cli bash "$shard" $a >/dev/null 2>&1; then bad "args-$a accepted"; else ok "args-$a refused"; fi
done
# check-matrix: every flow-style `part: [...]` list is rest + 1/N..N/N.
printf 'a:\n  part: [rest, 1/3, 2/3, 3/3]\nb:\n  part: ["rest", "1/2", "2/2"] # c\n' >good.yml
printf 'part: [rest, 1/4, 2/4, 4/4]\n' >gap.yml
printf 'part: [rest, 1/2, 2/2, 2/2]\n' >dup.yml
printf 'part: [1/2, 2/2]\n' >norest.yml
printf 'part: [rest, 1/2, 2/3, 3/3]\n' >mixed.yml
printf 'jobs: {}\n' >none.yml
if bash "$shard" check-matrix good.yml >/dev/null; then ok matrix-good; else bad matrix-good; fi
for f in gap dup norest mixed none; do
	if bash "$shard" check-matrix "$f.yml" >/dev/null 2>&1; then bad "matrix-$f accepted"; else ok "matrix-$f refused"; fi
done

# A listing that fails (compile error) fails the shard instead of running nothing.
echo 'func Broken() { undefined() }' >>cli/cli.go
if SHARD_PKG=./cli bash "$shard" 1/2 >/dev/null 2>&1; then bad broken-build-passes; else ok broken-build-fails; fi

exit $fail
