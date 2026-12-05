#!/usr/bin/env bash
# Runs connectedDebugAndroidTest on the CI emulator (ci.yml android-emulator,
# inside reactivecircus/android-emulator-runner, cwd mobile/android).
#
# 1. Settle: right after boot a system window (keyguard, an "isn't
#    responding" dialog, the launcher still starting) can hold window focus,
#    and Android 10+ lets only the focused app read the clipboard. Wait (up
#    to 120 s) until the focused window is not a dialog, dismissing the
#    keyguard and system dialogs; print what has focus.
#    Then probe what the clipboard tests need: a freshly started activity
#    (Settings) must get INPUT focus (InputDispatcher, not only
#    WindowManager's mCurrentFocus: CI runs 47530719410/47554441841 printed
#    the launcher as focused and still no test activity ever got focus that
#    boot). If it does not, print the diagnostics and repair: restart the
#    launcher, then SystemUI (WM Shell), probing after each; ::warning::
#    when a repair was needed.
# 2. Run the tests. If they fail, print a ::warning:: naming the failed
#    tests, keep that attempt's reports in app/build/first-attempt/ (the job
#    uploads them), set the step output retried=true and run them ONCE more
#    on the same emulator. The job fails only if the second run fails too;
#    a pass on the retry stays visible as the warning and the uploaded
#    first-attempt reports (CI run 47530719410: all five clipboard tests
#    timed out after a fresh boot; the same commit's tests had passed).
#    A failed attempt also saves the device's focus state (dumpsys window,
#    input, activities, SurfaceFlinger, input_focus events, a screenshot) in
#    app/build/first-attempt/device/ (or app/build/device-after-retry/).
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

# What has INPUT focus (InputDispatcher's FocusedWindows), e.g.
# "displayId=0, name='8d4ca2c com.android.settings/com.android.settings.Settings'".
input_focus() {
	adb_ shell dumpsys input 2>/dev/null | awk '/FocusedWindows:/ { if ($0 ~ /<none>/) exit; f = 1; next } f { sub(/^ +/, ""); print; exit }'
}

focus_diag() {
	echo "--- focus: window: $(focus)"
	echo "--- focus: input: $(input_focus)"
	echo "--- last input_focus events:"
	adb_ shell logcat -d -b events -t 400 2>/dev/null | grep -E 'input_focus|wm_focus' | tail -n 12
}

# Starts Settings and waits (30 s) until it has input focus; HOME after.
probe() {
	local i ok=1
	adb_ shell am start -W -n com.android.settings/.Settings >/dev/null 2>&1 || true
	for i in $(seq 1 15); do
		case "$(input_focus)" in
		*com.android.settings*) ok=0 && break ;;
		esac
		sleep 2
	done
	[ "$ok" = 0 ] || focus_diag
	adb_ shell input keyevent 3 >/dev/null 2>&1 || true # HOME
	adb_ shell am force-stop com.android.settings >/dev/null 2>&1 || true
	sleep 1
	return "$ok"
}

ensure_input_focus() {
	if probe; then
		echo "input focus probe: a started activity gets input focus"
		return 0
	fi
	local home
	home=$(adb_ shell cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null | tr -d '\r' | grep / | tail -n 1 | cut -d/ -f1)
	echo "::warning::input focus probe failed: a started activity did not get input focus; restarting the launcher (${home:-unknown})"
	[ -n "$home" ] && adb_ shell am force-stop "$home" >/dev/null 2>&1
	sleep 5
	if probe; then
		echo "::warning::input focus probe passed after restarting the launcher"
		return 0
	fi
	echo "::warning::input focus probe still failing; restarting SystemUI (WM Shell)"
	adb_ shell am crash com.android.systemui >/dev/null 2>&1 || true
	sleep 20
	settle
	if probe; then
		echo "::warning::input focus probe passed after restarting SystemUI"
		return 0
	fi
	echo "::warning::input focus probe still failing after restarting the launcher and SystemUI; running the tests anyway"
}

# Device state after a failed attempt, for the uploaded reports.
save_device_state() {
	local d=$1
	mkdir -p "$d"
	adb_ shell dumpsys window >"$d/dumpsys-window.txt" 2>&1
	adb_ shell dumpsys input >"$d/dumpsys-input.txt" 2>&1
	adb_ shell dumpsys activity activities >"$d/dumpsys-activities.txt" 2>&1
	adb_ shell dumpsys SurfaceFlinger >"$d/dumpsys-surfaceflinger.txt" 2>&1
	adb_ shell logcat -d -b events >"$d/logcat-events.txt" 2>&1
	adb_ shell logcat -d -s pqvoltFocus >"$d/logcat-pqvoltFocus.txt" 2>&1
	adb_ exec-out screencap -p >"$d/screen.png" 2>/dev/null
	echo "device state saved in $d; focus now:"
	focus_diag
	echo "--- pqvoltFocus (the tests' focus diagnostics, last 60 lines):"
	tail -n 60 "$d/logcat-pqvoltFocus.txt"
}

failed_tests() {
	awk '/<testcase /{n=$0; sub(/.*testcase name="/,"",n); sub(/".*/,"",n); c=$0; sub(/.*classname="/,"",c); sub(/".*/,"",c)}
		/<failure/{print c "." n}' app/build/outputs/androidTest-results/connected/debug/*.xml 2>/dev/null |
		sort -u | tr '\n' ' '
}

settle
ensure_input_focus
./gradlew "$@" connectedDebugAndroidTest && exit 0

failed=$(failed_tests)
echo "::warning::connectedDebugAndroidTest failed on the first attempt (${failed:-see the first-attempt reports}); retrying once on the same emulator"
rm -rf app/build/first-attempt
mkdir -p app/build/first-attempt
cp -R app/build/reports/androidTests app/build/first-attempt/reports 2>/dev/null || true
cp -R app/build/outputs/androidTest-results app/build/first-attempt/results 2>/dev/null || true
[ -n "${GITHUB_OUTPUT:-}" ] && echo "retried=true" >>"$GITHUB_OUTPUT"
save_device_state app/build/first-attempt/device

settle
ensure_input_focus
./gradlew "$@" connectedDebugAndroidTest && exit 0
save_device_state app/build/device-after-retry
exit 1
