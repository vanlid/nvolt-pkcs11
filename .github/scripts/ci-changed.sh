#!/bin/sh
# Job picker of ci.yml's `gate` job (rc2 item 27 I; absorbs the former
# mobile-changed.sh): prints go=, mobile=, ci= (true|false) and appends them
# to $GITHUB_OUTPUT when set.
#
#   go      Go jobs (test/SoftHSM, Go tests matrix, swtpm, tpm2-pkcs11, TPM probe):
#           **/*.go, go.mod, go.sum, build/pkcs11/** (wolf build scripts and
#           patches), testdata/**, .gitattributes. A changed file that matches
#           no rule at all (Makefile, install.sh, deploy/**, ...) also sets go.
#   mobile  Android/iOS jobs: mobile/**, pkg/mobile/**, internal/tools/iosfixture/**,
#           scripts/ios-build.sh, scripts/android-emulator-tests.sh, go.mod/go.sum
#           and the repo directories pkg/mobile imports (`go list -deps
#           ./pkg/mobile`, mapped to repo dirs; when go or the list is not
#           available: pkg/core/, pkg/types/, internal/crypto/, internal/vault/).
#   ci      anything under .github/ or scripts/ (workflow or script changed).
#           Not worth mapping scripts to jobs: ci=true makes go AND mobile true
#           (fail open: the changed workflow/script is exercised by all jobs).
# docs/** and *.md alone set nothing (ci.yml's paths-ignore skips those runs).
#
# Everything is true (fail open) when HEAVY=true (non-draft PR, tag,
# workflow_dispatch), for tags and workflow_dispatch regardless, for a
# branch's first push, and when the diff cannot be computed.
#
# Range: push = BEFORE..HEAD. pull_request synchronize = BEFORE..AFTER, only
# the commits of this push (the whole PR diff would make every push to a PR
# with code changes run everything, also a docs-only push; AFTER, not HEAD,
# because HEAD is GitHub's merge commit and would pull in base-branch changes).
# Other pull_request actions (opened, reopened) = BASE...HEAD.
#
# Env: EVENT (github.event_name), ACTION (github.event.action), REF_TYPE
#      (github.ref_type), HEAVY, BASE (pull_request.base.sha), BEFORE
#      (github.event.before: push and pull_request synchronize), AFTER
#      (pull_request.head.sha).
# Needs the history of both ends (actions/checkout fetch-depth: 0).
set -u

zero=0000000000000000000000000000000000000000
range=
case "${EVENT:-}" in
pull_request)
	if [ "${ACTION:-}" = synchronize ] && [ -n "${BEFORE:-}" ] && [ "${BEFORE:-}" != "$zero" ] && [ -n "${AFTER:-}" ]; then
		range="$BEFORE..$AFTER"
	else
		range="${BASE:-}...HEAD"
	fi
	;;
push)
	if [ "${REF_TYPE:-}" != tag ] && [ -n "${BEFORE:-}" ] && [ "${BEFORE:-}" != "$zero" ]; then
		range="$BEFORE..HEAD"
	fi
	;;
esac

go=true mobile=true ci=true
if [ "${HEAVY:-}" != true ] && [ -n "$range" ] && [ "$range" != "...HEAD" ] &&
	files=$(git diff --name-only "$range" 2>/dev/null); then
	go=false mobile=false ci=false
	# Repo directories pkg/mobile imports, as a case-pattern list.
	root=$(git rev-parse --show-toplevel 2>/dev/null)
	deps=
	if [ -n "$root" ] && [ -f "$root/go.mod" ] && command -v go >/dev/null 2>&1; then
		deps=$(cd "$root" && go list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' ./pkg/mobile 2>/dev/null |
			sed -n "s|^$root/||p" | sed 's|$|/|')
	fi
	[ -n "$deps" ] || deps='pkg/core/
pkg/types/
internal/crypto/
internal/vault/'
	oldifs=$IFS
	IFS='
'
	for f in $files; do
		IFS=$oldifs
		known=false
		case "$f" in
		docs/* | *.md) continue ;;
		.github/* | scripts/*) ci=true ;;
		esac
		case "$f" in
		mobile/* | pkg/mobile/* | internal/tools/iosfixture/* | scripts/ios-build.sh | scripts/android-emulator-tests.sh | go.mod | go.sum)
			mobile=true known=true ;;
		esac
		for d in $deps; do
			case "$f" in "$d"*) mobile=true known=true ;; esac
		done
		case "$f" in
		*.go | go.mod | go.sum | build/pkcs11/* | testdata/* | */testdata/* | .gitattributes)
			go=true known=true ;;
		.github/* | scripts/*) known=true ;;
		esac
		[ "$known" = true ] || go=true
		IFS='
'
	done
	IFS=$oldifs
	if [ "$ci" = true ]; then go=true mobile=true; fi
fi

for kv in go=$go mobile=$mobile ci=$ci; do
	echo "$kv"
	if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$kv" >>"$GITHUB_OUTPUT"; fi
done
