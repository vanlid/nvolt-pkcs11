#!/usr/bin/env bash
# Build/test the nvolt iOS app (mobile/ios).
#
#   scripts/ios-build.sh bind      gomobile bind -> mobile/ios/build/NvoltCore.xcframework
#   scripts/ios-build.sh project   bind + xcodegen -> mobile/ios/Nvolt.xcodeproj
#   scripts/ios-build.sh test      project + vault fixture + xcodebuild test on the
#                                  iOS simulator (scheme Nvolt)
#   scripts/ios-build.sh device-build
#                                  project + build-for-testing for generic iOS
#                                  devices, unsigned (scheme NvoltDevice: the
#                                  device-only hardware tests are built, not run)
#
# Env overrides:
#   FORCE=1             rebind even if the xcframework is up to date
#   GOMOBILE_SHIM_DIR   dir with the xcrun shim (gomobile passes unquoted SDK
#                       paths, which break on the SSD volume path with spaces)
#   SIM_NAME            simulator name (default "iPhone 16")
#   SIM_UDID            use this simulator directly
#   ONLY_TESTING        passed as -only-testing:<value> to xcodebuild test
#   DERIVED_DATA        xcodebuild -derivedDataPath (keep it on the internal disk)
#   FIXTURE_DIR         vault fixture for testSoftwareFakeJoinUnlockReveal
#                       (internal/tools/iosfixture; recreated on every test run)
#
# Simulator processes cannot open files on the SSD volume (open() blocks), so
# anything a simulator test reads from the host must live on the internal disk.
#
# All paths are quoted: the repo lives under "/Volumes/SSD USB-C Middle/...".
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IOS="$ROOT/mobile/ios"
BUILD="$IOS/build"
XCFW="$BUILD/NvoltCore.xcframework"
# DerivedData must be on the internal disk: simulator processes block forever in
# open() on files under /Volumes/SSD..., and XCTest opens the debug-map object
# files (DerivedData) to symbolicate every assertion failure -> hung test run.
DERIVED="${DERIVED_DATA:-$HOME/Library/Caches/nvolt-ios/DerivedData}"
SCHEME="Nvolt"
DEVICE_SCHEME="NvoltDevice"
# Single-use (the test pushes to it): recreated by every `test` run.
FIXTURE="${FIXTURE_DIR:-$HOME/Library/Caches/nvolt-ios/fixture}"
SIM_NAME="${SIM_NAME:-iPhone 16}"
IOS_MIN="18.0"

setup_env() {
	# DEVELOPER_DIR (Xcode on the SSD), GOCACHE, GOMODCACHE ...
	if [ -f "$HOME/.zprofile" ]; then
		# shellcheck disable=SC1091
		set +u; source "$HOME/.zprofile" >/dev/null 2>&1 || true; set -u
	fi
	export PATH="$HOME/go/bin:/opt/homebrew/bin:$PATH"
}

log() { printf '==> %s\n' "$*" >&2; }

# True when the xcframework is older than any Go source it is built from.
bind_stale() {
	[ -d "$XCFW" ] || return 0
	local newer
	# internal/tools (host-only commands such as iosfixture) is not bound.
	newer="$(find "$ROOT/pkg" "$ROOT/internal" -path "$ROOT/internal/tools" -prune -o \
		-name '*.go' -newer "$XCFW" -print -quit 2>/dev/null)"
	[ -n "$newer" ] && return 0
	[ "$ROOT/go.mod" -nt "$XCFW" ] || [ "$ROOT/go.sum" -nt "$XCFW" ]
}

cmd_bind() {
	if [ "${FORCE:-0}" != "1" ] && ! bind_stale; then
		log "xcframework up to date ($XCFW); FORCE=1 to rebind"
		return
	fi
	log "gomobile bind -> $XCFW"
	mkdir -p "$BUILD"
	rm -rf "$XCFW"
	# The xcrun shim only for gomobile (xcodebuild's own xcrun calls bypass it).
	local shim="${GOMOBILE_SHIM_DIR:-$HOME/dev/work/out/.gomobile-shim}"
	(cd "$ROOT" && PATH="$shim:$PATH" gomobile bind -target ios,iossimulator -iosversion "$IOS_MIN" \
		-o "$XCFW" ./pkg/mobile)
	touch "$XCFW"
}

cmd_project() {
	cmd_bind
	log "xcodegen -> $IOS/Nvolt.xcodeproj"
	(cd "$IOS" && xcodegen generate --spec project.yml --quiet)
}

# Prints the UDID of the simulator to test on (ruling R2): SIM_NAME if it
# exists; else create it when the device type exists; else the first iPhone.
pick_simulator() {
	if [ -n "${SIM_UDID:-}" ]; then echo "$SIM_UDID"; return; fi
	local json
	json="$(xcrun simctl list -j devices available devicetypes runtimes)"
	SIM_JSON="$json" SIM_NAME="$SIM_NAME" /usr/bin/python3 -I -c '
import json, os, sys
d = json.loads(os.environ["SIM_JSON"])
name = os.environ["SIM_NAME"]
ios = [r for r in d["runtimes"] if r.get("isAvailable") and r.get("platform", "iOS") == "iOS"
       and r["identifier"].startswith("com.apple.CoreSimulator.SimRuntime.iOS")]
ios.sort(key=lambda r: [int(x) for x in r["version"].split(".")])
ids = {r["identifier"] for r in ios}
devs = [(rt, dv) for rt, ds in d["devices"].items() if rt in ids for dv in ds if dv.get("isAvailable")]
for rt, dv in devs:
    if dv["name"] == name:
        print("use", dv["udid"]); sys.exit()
if ios:
    rt = ios[-1]
    types = {t["name"]: t["identifier"] for t in d["devicetypes"]}
    supported = {t["identifier"] for t in rt.get("supportedDeviceTypes", [])} or set(types.values())
    if name in types and types[name] in supported:
        print("create", types[name], rt["identifier"]); sys.exit()
for rt, dv in devs:
    if dv["name"].startswith("iPhone"):
        print("use", dv["udid"]); sys.exit()
sys.exit("no available iOS simulator (is the iOS simulator runtime installed? xcrun simctl list runtimes)")
' | {
		read -r action a b
		case "$action" in
		use) echo "$a" ;;
		create)
			log "creating simulator \"$SIM_NAME\" ($a, $b)"
			xcrun simctl create "$SIM_NAME" "$a" "$b"
			;;
		esac
	}
}

cmd_test() {
	cmd_project
	local udid
	udid="$(pick_simulator)"
	[ -n "$udid" ] || { echo "no simulator" >&2; exit 1; }
	log "vault fixture -> $FIXTURE"
	(cd "$ROOT" && go run ./internal/tools/iosfixture -out "$FIXTURE" >/dev/null)
	log "xcodebuild test on simulator $udid"
	local extra=()
	[ -n "${ONLY_TESTING:-}" ] && extra+=("-only-testing:$ONLY_TESTING")
	# xcodebuild hands TEST_RUNNER_<X> to the test process as <X>.
	TEST_RUNNER_NVOLT_FIXTURE="$FIXTURE" xcodebuild test \
		-project "$IOS/Nvolt.xcodeproj" \
		-scheme "$SCHEME" \
		-destination "id=$udid" \
		-derivedDataPath "$DERIVED" \
		-test-timeouts-enabled YES \
		-default-test-execution-time-allowance 120 \
		CODE_SIGNING_ALLOWED=NO \
		${extra[@]+"${extra[@]}"}
}

cmd_device_build() {
	cmd_project
	log "xcodebuild build-for-testing (generic iOS device, unsigned)"
	xcodebuild build-for-testing \
		-project "$IOS/Nvolt.xcodeproj" \
		-scheme "$DEVICE_SCHEME" \
		-destination "generic/platform=iOS" \
		-derivedDataPath "$DERIVED" \
		CODE_SIGNING_ALLOWED=NO
}

usage() {
	sed -n '2,/^set -e/p' "$0" | sed -e '/^set -e/d' -e 's/^# \{0,1\}//' >&2
	exit 2
}

main() {
	[ $# -ge 1 ] || usage
	setup_env
	case "$1" in
	bind) cmd_bind ;;
	project) cmd_project ;;
	test) cmd_test ;;
	device-build) cmd_device_build ;;
	*) usage ;;
	esac
}

main "$@"
