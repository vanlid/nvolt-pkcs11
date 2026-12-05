#!/usr/bin/env bash
# Runs connectedDebugAndroidTest on the CI emulator (ci.yml android-emulator,
# inside reactivecircus/android-emulator-runner, cwd mobile/android).
#
# 1. Settle: right after boot a system window (keyguard, an "isn't
#    responding" dialog, the launcher still starting) can hold window focus,
#    and Android 10+ lets only the focused app read the clipboard. Wait (up
#    to 120 s) until the focused window is not a dialog, dismissing the
#    keyguard and system dialogs; print what has focus.
# 2. Run the tests. If they fail, print a ::warning:: naming the failed
#    tests, keep that attempt's reports in app/build/first-attempt/ (the job
#    uploads them), set the step output retried=true and run them ONCE more
#    on the same emulator. The job fails only if the second run fails too;
#    a pass on the retry stays visible as the warning and the uploaded
#    first-attempt reports (CI run 47530719410: all five clipboard tests
#    timed out after a fresh boot; the same commit's tests had passed).
#
# Usage: scripts/android-emulator-tests.sh <gradle args...>
set -uo pipefail

ADB=$(command -v adb || echo "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}/platform-tools/adb")
adb_() { "$ADB" -s "${ANDROID_SERIAL:-emulator-5554}" "$@"; }

focus() { adb_ shell dumpsys window 2>/dev/null | grep -m1 'mCurrentFocus' | sed 's/^ *//'; }

settle() {
	adb_ shell wm dismiss-keyguard >/dev/null 2>&1 || true
	local f="" i
	for i in $(seq 1 60); do
		f=$(focus)
		case "$f" in
		*"Not Responding"* | *"isn't responding"* | *Keyguard* | *NotificationShade* | *"=null"* | "")
			adb_ shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null 2>&1 || true
			adb_ shell input keyevent 3 >/dev/null 2>&1 || true # HOME
			sleep 2
			;;
		*)
			echo "emulator settled after $((i * 2 - 2)) s; focus: $f"
			return 0
			;;
		esac
	done
	echo "::warning::emulator focus did not settle in 120 s (last: $f); running the tests anyway"
}

failed_tests() {
	awk '/<testcase /{n=$0; sub(/.*testcase name="/,"",n); sub(/".*/,"",n); c=$0; sub(/.*classname="/,"",c); sub(/".*/,"",c)}
		/<failure/{print c "." n}' app/build/outputs/androidTest-results/connected/debug/*.xml 2>/dev/null |
		sort -u | tr '\n' ' '
}

settle
./gradlew "$@" connectedDebugAndroidTest && exit 0

failed=$(failed_tests)
echo "::warning::connectedDebugAndroidTest failed on the first attempt (${failed:-see the first-attempt reports}); retrying once on the same emulator"
rm -rf app/build/first-attempt
mkdir -p app/build/first-attempt
cp -R app/build/reports/androidTests app/build/first-attempt/reports 2>/dev/null || true
cp -R app/build/outputs/androidTest-results app/build/first-attempt/results 2>/dev/null || true
[ -n "${GITHUB_OUTPUT:-}" ] && echo "retried=true" >>"$GITHUB_OUTPUT"

settle
./gradlew "$@" connectedDebugAndroidTest
