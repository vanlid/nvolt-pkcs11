#!/bin/sh
# Fixture test for .github/scripts/ci-changed.sh (rc2 item 27 I): a temp git
# repo with commits; asserts the go/mobile/ci outputs per kind of change.
# Run: scripts/test-ci-changed.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script="$here/../.github/scripts/ci-changed.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cd "$tmp"
git init -q .
git config user.name t
git config user.email t@example.invalid
git config commit.gpgsign false
mkdir -p cmd pkg/core pkg/mobile mobile/android docs scripts .github/workflows build/pkcs11 internal/cli/testdata
for f in cmd/main.go pkg/core/a.go pkg/mobile/m.go mobile/android/App.kt docs/a.md README.md \
	scripts/x.sh .github/workflows/ci.yml build/pkcs11/build-module.sh go.mod go.sum \
	internal/cli/testdata/g.txt Makefile; do
	echo base >"$f"
done
git add -A && git commit -qm base
base=$(git rev-parse HEAD)

fail=0
# check NAME "files to change" EVENT EXPECT [HEAVY] [REF_TYPE] [BASE_OVERRIDE]
check() {
	name=$1 files=$2 event=$3 expect=$4 heavy=${5:-false} reftype=${6:-branch} baseov=${7:-}
	git checkout -q "$base" 2>/dev/null
	git checkout -q -B t "$base"
	for f in $files; do
		mkdir -p "$(dirname "$f")"
		echo "change $name" >>"$f"
	done
	git add -A && git commit -qm "$name" --allow-empty
	b=${baseov:-$base}
	[ "$b" != EMPTY ] || b=
	got=$(EVENT=$event REF_TYPE=$reftype HEAVY=$heavy BASE=$b BEFORE=$b GITHUB_OUTPUT= sh "$script" | tr '\n' ' ')
	if [ "$got" = "$expect " ]; then echo "ok   $name"; else echo "FAIL $name: got '$got' want '$expect'"; fail=1; fi
}

T="go=true mobile=true ci=true"
check go-only "cmd/main.go" pull_request "go=true mobile=false ci=false"
check go-mod "go.mod" pull_request "go=true mobile=true ci=false"
check wolf-build "build/pkcs11/build-module.sh" push "go=true mobile=false ci=false"
check testdata "internal/cli/testdata/g.txt" pull_request "go=true mobile=false ci=false"
check mobile-only "mobile/android/App.kt" pull_request "go=false mobile=true ci=false"
check mobile-deps "pkg/core/a.go" pull_request "go=true mobile=true ci=false"
check pkg-mobile "pkg/mobile/m.go" push "go=true mobile=true ci=false"
check docs-only "docs/a.md README.md" pull_request "go=false mobile=false ci=false"
check unknown-file "Makefile" pull_request "go=true mobile=false ci=false"
check workflow "$(printf '.github/workflows/ci.yml')" pull_request "$T"
check script "scripts/x.sh" push "$T"
check ios-script "scripts/ios-build.sh" pull_request "$T"
check unknown-range "cmd/main.go" pull_request "$T" false branch EMPTY
check unknown-range-zero "mobile/android/App.kt" push "$T" false branch 0000000000000000000000000000000000000000
check bad-range "cmd/main.go" pull_request "$T" false branch deadbeefdeadbeefdeadbeefdeadbeefdeadbeef
check dispatch "docs/a.md" workflow_dispatch "$T"
check tag "docs/a.md" push "$T" true tag
check ready-pr "docs/a.md" pull_request "$T" true

# GITHUB_OUTPUT is appended to when set.
git checkout -q -B t "$base"
echo x >>cmd/main.go && git add -A && git commit -qm out
EVENT=pull_request BASE=$base HEAVY=false GITHUB_OUTPUT="$tmp/out" sh "$script" >/dev/null
if [ "$(tr '\n' ' ' <"$tmp/out")" = "go=true mobile=false ci=false " ]; then echo "ok   github-output"; else echo "FAIL github-output"; fail=1; fi

exit $fail
