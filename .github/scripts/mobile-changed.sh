#!/bin/sh
# Path filter of the app test jobs in ci.yml (rc2 item 27 G / 27 H): prints
# run=true|false (and appends it to $GITHUB_OUTPUT when set).
#
# run=true when the change touches the apps or what they are built from:
#   mobile/**, pkg/mobile/**, internal/tools/iosfixture/** (the test vault),
#   scripts/ios-build.sh, .github/workflows/ci.yml, this script.
# Always true for tags, workflow_dispatch, a branch's first push, or when the
# diff cannot be computed (fail open: an unknown range runs the tests).
#
# Env: EVENT (github.event_name), REF_TYPE (github.ref_type),
#      BASE (pull_request.base.sha), BEFORE (push: github.event.before).
# Needs the history of both ends (actions/checkout fetch-depth: 0).
set -u

zero=0000000000000000000000000000000000000000
range=
case "${EVENT:-}" in
pull_request) range="${BASE:-}...HEAD" ;;
push)
	if [ "${REF_TYPE:-}" != tag ] && [ -n "${BEFORE:-}" ] && [ "${BEFORE:-}" != "$zero" ]; then
		range="$BEFORE..HEAD"
	fi
	;;
esac

run=true
if [ -n "$range" ] && [ "$range" != "...HEAD" ]; then
	if files=$(git diff --name-only "$range" 2>/dev/null); then
		if printf '%s\n' "$files" | grep -qE '^(mobile/|pkg/mobile/|internal/tools/iosfixture/|scripts/ios-build\.sh$|\.github/workflows/ci\.yml$|\.github/scripts/mobile-changed\.sh$)'; then
			run=true
		else
			run=false
		fi
	fi
fi

echo "run=$run"
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "run=$run" >>"$GITHUB_OUTPUT"; fi
