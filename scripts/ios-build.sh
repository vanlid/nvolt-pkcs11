#!/usr/bin/env bash
# Build/test the pqvolt iOS app (mobile/ios; targets keep their Nvolt names,
# the product is pqvolt.app, bundle ID dev.vanlid.pqvolt).
#
#   scripts/ios-build.sh bind      gomobile bind -> mobile/ios/build/NvoltCore.xcframework
#   scripts/ios-build.sh project   bind + xcodegen -> mobile/ios/Nvolt.xcodeproj
#   scripts/ios-build.sh test      project + vault fixture + xcodebuild test on the
#                                  iOS simulator (scheme Nvolt: NvoltTests unit tests
#                                  and the NvoltUITests XCUITests on the fake client
#                                  and, RealCoreUITests, on the real Go core + fixture)
#   scripts/ios-build.sh ipa       project + Release build for iphoneos, unsigned
#                                  (CODE_SIGNING_ALLOWED=NO) -> Payload/pqvolt.app zipped
#                                  to $IPA_OUT (default ~/dev/work/out/pqvolt-ios.ipa);
#                                  Sideloadly signs and installs it. IOS_CONFIG=Dev builds
#                                  the dev family instead (dev.vanlid.pqvolt.dev, "pqvolt dev",
#                                  AppIcon-Dev; default out pqvolt-dev-ios.ipa)
#   scripts/ios-build.sh sim-udid  print the UDID of the simulator `test` would use
#                                  (SIM_NAME/SIM_UDID; creates it like `test` does).
#                                  CI boots it early (in the background) and hands
#                                  it to `test` as SIM_UDID.
#   scripts/ios-build.sh sim-boot  like sim-udid, and also shuts down every other booted
#                                  simulator and boots this one in the background
#                                  (log: $SIM_BOOT_LOG, default /dev/null)
#   scripts/ios-build.sh sim-build project + build-for-testing for the simulator `test`
#                                  would use, no tests (warms DERIVED_DATA; the
#                                  vanlid-mac warm VM layer, .github/scripts/mac-layer.sh)
#   scripts/ios-build.sh device-build
#                                  project + build-for-testing for generic iOS
#                                  devices, unsigned (scheme NvoltDevice: the
#                                  device-only hardware tests are built, not run)
#
# Env overrides:
#   FORCE=1             rebind even if the xcframework is up to date
#   GOMOBILE_SHIM_DIR   dir with the xcrun shim (gomobile passes unquoted SDK
#                       paths, which break on the SSD volume path with spaces).
#                       Used only when the iOS SDK path contains a space (the
#                       local Xcode on the SSD); CI runners do not need it.
#   SIM_NAME            simulator name (default "iPhone 16")
#   SIM_UDID            use this simulator directly
#   ONLY_TESTING        passed as -only-testing:<value> to xcodebuild test
#   UI_TEST_WORKERS     parallel XCUITest workers for NvoltUITests (default 3:
#                       one build, xcodebuild clones the simulator per worker;
#                       1 = serial on the one simulator)
#   DERIVED_DATA        xcodebuild -derivedDataPath (keep it on the internal disk)
#   IOS_PREBUILT=1      `test` skips build-for-testing when DERIVED_DATA already has
#                       the products of this commit (the vanlid-mac warm layer sets
#                       it on an exact key match: .github/scripts/mac-layer.sh use)
#   IPA_OUT             where `ipa` writes the .ipa
#   IOS_CONFIG          `ipa` build configuration: Release (default) or Dev
#   FIXTURE_DIR         vault fixture for testSoftwareFakeJoinUnlockReveal and
#                       RealCoreUITests (internal/tools/iosfixture; recreated on
#                       every test run)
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
# Product name and bundle ID (project.yml, rc2 item 14).
APP_NAME="pqvolt"
BUNDLE_ID="dev.vanlid.pqvolt"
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
	# The xcrun shim only for gomobile (xcodebuild's own xcrun calls bypass it),
	# and only when the SDK path has a space: gomobile hands it to cgo unquoted.
	local sdk path="$PATH"
	sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
	case "$sdk" in
	*" "*)
		local shim="${GOMOBILE_SHIM_DIR:-$HOME/dev/work/out/.gomobile-shim}"
		[ -x "$shim/xcrun" ] || {
			echo "iOS SDK path has a space ($sdk) and no xcrun shim at $shim/xcrun (set GOMOBILE_SHIM_DIR)" >&2
			exit 1
		}
		log "SDK path has a space: using the xcrun shim in $shim"
		path="$shim:$PATH"
		;;
	esac
	(cd "$ROOT" && PATH="$path" gomobile bind -target ios,iossimulator -iosversion "$IOS_MIN" \
		-o "$XCFW" ./pkg/mobile)
	touch "$XCFW"
}

cmd_project() {
	cmd_bind
	log "xcodegen -> $IOS/Nvolt.xcodeproj"
	(cd "$IOS" && xcodegen generate --spec project.yml --quiet)
}

# Prints the UDID of the simulator to test on (ruling R2): SIM_NAME if it
# exists; else create it when the device type exists; else the first
# simulator of the same family (iPad for an "iPad ..." name, else iPhone).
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
# Same family as SIM_NAME ("iPad ..." -> the first iPad), else the first iPhone.
family = "iPad" if name.startswith("iPad") else "iPhone"
for rt, dv in devs:
    if dv["name"].startswith(family):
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

# Shuts down every booted simulator except $1 (a VM has room for one).
stop_other_sims() {
	local u
	for u in $(xcrun simctl list devices booted | sed -n 's/.*(\([0-9A-F-]\{36\}\)) (Booted).*/\1/p'); do
		[ "$u" = "$1" ] && continue
		log "shutting down the other booted simulator $u"
		xcrun simctl shutdown "$u" >/dev/null 2>&1 || true
	done
}

cmd_sim_boot() {
	local udid
	udid="$(pick_simulator)"
	[ -n "$udid" ] || { echo "no simulator" >&2; exit 1; }
	stop_other_sims "$udid"
	nohup xcrun simctl bootstatus "$udid" -b >"${SIM_BOOT_LOG:-/dev/null}" 2>&1 &
	echo "$udid"
}

cmd_sim_build() {
	cmd_project
	local udid
	udid="$(pick_simulator)"
	[ -n "$udid" ] || { echo "no simulator" >&2; exit 1; }
	log "xcodebuild build-for-testing (simulator $udid)"
	xcodebuild build-for-testing -project "$IOS/Nvolt.xcodeproj" -scheme "$SCHEME" \
		-destination "id=$udid" -derivedDataPath "$DERIVED" CODE_SIGNING_ALLOWED=NO
}

cmd_test() {
	cmd_project
	local udid
	udid="$(pick_simulator)"
	[ -n "$udid" ] || { echo "no simulator" >&2; exit 1; }
	log "vault fixture -> $FIXTURE"
	(cd "$ROOT" && go run ./internal/tools/iosfixture -out "$FIXTURE" >/dev/null)
	local common=(
		-project "$IOS/Nvolt.xcodeproj"
		-scheme "$SCHEME"
		-destination "id=$udid"
		-derivedDataPath "$DERIVED"
		CODE_SIGNING_ALLOWED=NO
	)
	# Boot and wait for SpringBoard first: a test launch while the simulator
	# is still booting is refused ("Application failed preflight checks").
	stop_other_sims "$udid"
	log "booting simulator $udid"
	xcrun simctl boot "$udid" >/dev/null 2>&1 || true
	xcrun simctl bootstatus "$udid" >/dev/null
	local xctestrun
	xctestrun="$(ls "$DERIVED"/Build/Products/"$SCHEME"_iphonesimulator*.xctestrun 2>/dev/null | head -1 || true)"
	if [ "${IOS_PREBUILT:-}" = 1 ] && [ -n "$xctestrun" ]; then
		log "build products of this commit in $DERIVED: no build-for-testing"
	else
		log "xcodebuild build-for-testing (simulator $udid)"
		xcodebuild build-for-testing "${common[@]}"
		xctestrun="$(ls "$DERIVED"/Build/Products/"$SCHEME"_iphonesimulator*.xctestrun | head -1)"
	fi
	# project.yml: screenshots, not a screen recording (software H.264 in a VM).
	log "UI test screen capture: $(plutil -extract NvoltUITests.PreferredScreenCaptureFormat raw -o - "$xctestrun" 2>/dev/null || echo '?')"
	# One test bundle per run: run together, the hosted unit tests and the UI
	# tests launch pqvolt.app at the same time and the simulator refuses one
	# of them ("Application failed preflight checks", Busy).
	local bundles=(NvoltTests NvoltUITests)
	[ -n "${ONLY_TESTING:-}" ] && bundles=("$ONLY_TESTING")
	local b try out rc par
	out="$(mktemp "${TMPDIR:-/tmp}/nvolt-test.XXXXXX")"
	for b in "${bundles[@]}"; do
		# Back-to-back launches also hit "Busy": settle, and retry that once.
		for try in 1 2; do
			xcrun simctl terminate "$udid" "$BUNDLE_ID" >/dev/null 2>&1 || true
			sleep 5
			log "xcodebuild test-without-building -only-testing:$b (attempt $try)"
			rc=0
			par=()
			if [ "$b" = NvoltUITests ] && [ "${UI_TEST_WORKERS:-3}" -gt 1 ]; then
				par=(-parallel-testing-enabled YES -parallel-testing-worker-count "${UI_TEST_WORKERS:-3}")
			fi
			# xcodebuild hands TEST_RUNNER_<X> to the test process as <X>.
			TEST_RUNNER_NVOLT_FIXTURE="$FIXTURE" xcodebuild test-without-building "${common[@]}" \
				-test-timeouts-enabled YES \
				-default-test-execution-time-allowance 120 \
				${par[@]+"${par[@]}"} "-only-testing:$b" 2>&1 | tee "$out" || rc=$?
			[ "$rc" -eq 0 ] && break
			if [ "$try" -eq 1 ] && grep -q "Application failed preflight checks" "$out"; then
				log "simulator was busy launching the app; rebooting it and retrying $b once"
				xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true
				xcrun simctl boot "$udid"
				xcrun simctl bootstatus "$udid" >/dev/null
				continue
			fi
			rm -f "$out"
			exit "$rc"
		done
	done
	rm -f "$out"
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

cmd_ipa() {
	cmd_project
	local config="${IOS_CONFIG:-Release}" def="$HOME/dev/work/out/pqvolt-ios.ipa"
	case "$config" in
	Release) ;;
	Dev) def="$HOME/dev/work/out/pqvolt-dev-ios.ipa" ;;
	*) echo "IOS_CONFIG must be Release or Dev" >&2; exit 2 ;;
	esac
	local out="${IPA_OUT:-$def}"
	# Absolute: the zip runs inside the staging dir.
	case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
	log "xcodebuild $config for iphoneos (unsigned)"
	xcodebuild build \
		-project "$IOS/Nvolt.xcodeproj" \
		-scheme "$SCHEME" \
		-configuration "$config" \
		-sdk iphoneos \
		-destination "generic/platform=iOS" \
		-derivedDataPath "$DERIVED" \
		CODE_SIGNING_ALLOWED=NO \
		${PQVOLT_BUILD_NUMBER:+PQVOLT_BUILD_NUMBER="$PQVOLT_BUILD_NUMBER"} \
		${PQVOLT_BUILD_COMMIT:+PQVOLT_BUILD_COMMIT="$PQVOLT_BUILD_COMMIT"}
	local app="$DERIVED/Build/Products/$config-iphoneos/$APP_NAME.app"
	[ -d "$app" ] || { echo "no $app" >&2; exit 1; }
	local stage
	stage="$(mktemp -d "${TMPDIR:-/tmp}/nvolt-ipa.XXXXXX")"
	mkdir -p "$stage/Payload" "$(dirname "$out")"
	# ditto keeps symlinks and permissions; no AppleDouble files.
	ditto "$app" "$stage/Payload/$APP_NAME.app"
	rm -f "$out"
	(cd "$stage" && zip -qry -X "$out" Payload)
	rm -rf "$stage"
	log "wrote $out"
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
	sim-udid) pick_simulator ;;
	sim-boot) cmd_sim_boot ;;
	sim-build) cmd_sim_build ;;
	device-build) cmd_device_build ;;
	ipa) cmd_ipa ;;
	*) usage ;;
	esac
}

main "$@"
