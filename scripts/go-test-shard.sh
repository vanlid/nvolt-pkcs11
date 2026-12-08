#!/usr/bin/env bash
# go-test-shard.sh: one part of `go test ./...`, so CI can run the Go tests as
# parallel jobs (rc2 CI speed). internal/cli is the slow package (~170-190 s of
# serial tests in one test binary); it is split by test NAME into N shards, and
# every other package runs as one more part ("rest").
#
#   scripts/go-test-shard.sh rest [go test flags]    every package except SHARD_PKG
#   scripts/go-test-shard.sh K/N  [go test flags]    shard K of N of SHARD_PKG: the
#                                                    tests at index i of the sorted
#                                                    `go test -list` output with
#                                                    i % N == K-1, run with an
#                                                    anchored -run '^(A|B|...)$'
#   scripts/go-test-shard.sh check N [go test flags] prove the partition only
#   scripts/go-test-shard.sh check-matrix FILE       every flow-style `part: [...]` list
#                                                    in FILE (ci.yml) is `rest` plus
#                                                    exactly 1/N .. N/N (a shard
#                                                    missing from a matrix would
#                                                    drop its tests silently)
#
# Every K/N run first does `check N`: shards 1..N together hold every listed test
# exactly once, so no test is silently dropped (a new test lands in some shard
# automatically; nothing to maintain). `rest` + all K/N = `go test ./...`.
# The listing includes Example/Fuzz/Benchmark names too (-run selects examples
# and fuzz seed corpora the same way `go test` runs them).
#
# Env: GO_TEST_TAGS  build tags, used for listing AND running (so a -tags pkcs11
#                    shard lists the pkcs11 build's tests)
#      SHARD_PKG     the sharded package (default ./internal/cli)
# Tested by scripts/test-go-test-shard.sh (temp module).
set -euo pipefail

pkg=${SHARD_PKG:-./internal/cli}
tags=()
if [ -n "${GO_TEST_TAGS:-}" ]; then tags=(-tags "$GO_TEST_TAGS"); fi

usage() {
	sed -n '2,/^set -e/p' "$0" | sed -e '/^set -e/d' -e 's/^# \{0,1\}//' >&2
	exit 2
}

# Sorted top-level test names of $pkg (one per line). Fails when the listing
# fails or prints a line that is not a test name or the final "ok" line.
list_tests() {
	local out
	out=$(go test ${tags[@]+"${tags[@]}"} "$@" -list '.*' "$pkg")
	printf '%s\n' "$out" | awk '
		/^ok[ \t]/ { ok = 1; next }
		/^[^ \t]+$/ { print; next }
		{ print "go-test-shard: unexpected -list line: " $0 > "/dev/stderr"; bad = 1 }
		END { if (!ok || bad) exit 1 }' | LC_ALL=C sort
}

# select_shard K N < names
select_shard() { awk -v k="$1" -v n="$2" '(NR - 1) % n == k - 1'; }

is_count() { case "$1" in '' | *[!0-9]* | 0*) return 1 ;; esac; }

# check_partition N NAMES
check_partition() {
	local n=$1 names=$2 all k sizes="" dup
	all=$(printf '%s\n' "$names" | sed '/^$/d')
	[ -n "$all" ] || { echo "go-test-shard: no tests listed in $pkg" >&2; return 1; }
	local union=""
	for k in $(seq 1 "$n"); do
		local part
		part=$(printf '%s\n' "$all" | select_shard "$k" "$n")
		sizes="$sizes $(printf '%s' "$part" | grep -c . || true)"
		union="$union$part"$'\n'
	done
	union=$(printf '%s' "$union" | sed '/^$/d' | LC_ALL=C sort)
	dup=$(printf '%s\n' "$union" | uniq -d)
	if [ -n "$dup" ]; then
		echo "go-test-shard: tests in more than one shard: $dup" >&2
		return 1
	fi
	if [ "$union" != "$all" ]; then
		echo "go-test-shard: shards 1..$n do not cover the -list output of $pkg:" >&2
		diff <(printf '%s\n' "$all") <(printf '%s\n' "$union") >&2 || true
		return 1
	fi
	echo "go-test-shard: $(printf '%s\n' "$all" | grep -c .) tests of $pkg${GO_TEST_TAGS:+ (-tags $GO_TEST_TAGS)} in $n shards, sizes:$sizes; union = go test -list, each test once"
}

[ $# -ge 1 ] || usage
mode=$1
shift

case "$mode" in
check-matrix)
	file=${1:-}
	[ -f "$file" ] || usage
	lists=$(sed -n 's/^[[:space:]]*part:[[:space:]]*\[\(.*\)\][[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$file")
	[ -n "$lists" ] || { echo "go-test-shard: no 'part: [...]' matrix in $file" >&2; exit 1; }
	status=0
	while IFS= read -r l; do
		items=$(printf '%s\n' "$l" | tr ',' '\n' | tr -d ' "'"'"'' | sed '/^$/d')
		ns=$(printf '%s\n' "$items" | sed -n 's|^[0-9]*/\([0-9]*\)$|\1|p' | sort -u)
		want="rest"
		if [ "$(printf '%s\n' "$ns" | grep -c .)" = 1 ] && is_count "$ns"; then
			for k in $(seq 1 "$ns"); do want="$want"$'\n'"$k/$ns"; done
		else
			want="(one shard count N)"
		fi
		if [ "$(printf '%s\n' "$items" | LC_ALL=C sort)" = "$(printf '%s\n' "$want" | LC_ALL=C sort)" ]; then
			echo "ok   matrix part: [$l]"
		else
			echo "FAIL matrix part: [$l]: want rest + 1/N..N/N, each once" >&2
			status=1
		fi
	done <<<"$lists"
	exit $status
	;;
rest)
	self=$(go list ${tags[@]+"${tags[@]}"} "$pkg")
	pkgs=()
	while IFS= read -r p; do
		[ "$p" = "$self" ] || pkgs+=("$p")
	done < <(go list ${tags[@]+"${tags[@]}"} ./...)
	[ ${#pkgs[@]} -gt 0 ] || { echo "go-test-shard: no packages" >&2; exit 1; }
	echo "go-test-shard: rest = ${#pkgs[@]} packages (all of ./... except $self)"
	go test ${tags[@]+"${tags[@]}"} "$@" "${pkgs[@]}"
	;;
check)
	n=${1:-}
	is_count "$n" || usage
	shift
	names=$(list_tests "$@")
	check_partition "$n" "$names"
	;;
*/*)
	k=${mode%/*} n=${mode#*/}
	{ is_count "$k" && is_count "$n" && [ "$k" -le "$n" ]; } || usage
	names=$(list_tests "$@")
	check_partition "$n" "$names"
	mine=$(printf '%s\n' "$names" | select_shard "$k" "$n")
	if [ -z "$mine" ]; then
		echo "go-test-shard: shard $k/$n of $pkg is empty (fewer tests than shards)"
		exit 0
	fi
	re="^($(printf '%s\n' "$mine" | paste -sd '|' -))\$"
	echo "go-test-shard: shard $k/$n of $pkg: $(printf '%s\n' "$mine" | grep -c .) tests"
	go test ${tags[@]+"${tags[@]}"} "$@" -run "$re" "$pkg"
	;;
*) usage ;;
esac
