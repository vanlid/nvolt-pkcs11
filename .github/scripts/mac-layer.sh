#!/usr/bin/env bash
# Warm VM layer of the vanlid-mac self-hosted runner (Tart macOS VM on the Mac
# mini, vanlid/github-runners mac/). Like a Docker layer: the Mac host builds a
# clone of its base VM once per commit of this repo whose inputs changed (only
# develop/dist commits or the pushed commit of a run of this repo, never a fork),
# runs `build` in it, and boots each job's VM from the newest fitting layer. The
# layer holds public modules and build outputs only (no tokens, no secrets).
#
#   .github/scripts/mac-layer.sh build DIR   (in the layer VM, at the repo root of
#        the runner's workspace path) warm the module and build caches, bind the
#        xcframework and keep a copy in DIR, build-for-testing into DIR/DerivedData,
#        boot each CI simulator once; writes DIR/layer.env last
#   .github/scripts/mac-layer.sh use         (in an ios / ios-ui job, after go-setup
#        found the layer: env CI_GO_LAYER=true) toolchain versions; the baked
#        xcframework when its key (.github/scripts/ios-bind-key.sh) equals this
#        commit's (step output bind-hit=true); DerivedData of the layer
#        (CI_DERIVED_DATA) when the job runs in the workspace the layer was built in,
#        and IOS_PREBUILT=1 (no build-for-testing, scripts/ios-build.sh) when its
#        app key (app_key below) also equals this commit's
#
# Env VANLID_LAYER (set by the runner's .env in a layer VM): the layer folder.
# A stale layer is never wrong, only less warm: Go's caches are content
# addressed, Xcode rebuilds what changed, and the xcframework is reused only on
# an exact key match.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
XCFW=mobile/ios/build/NvoltCore.xcframework
# Simulators of the ios and ios-ui jobs (ci.yml SIM_NAME / matrix.sim).
SIMS=("iPhone 17" "iPad Air 11-inch (M3)")

# Everything the simulator build products depend on: the app sources and
# project, the build script, the resources it copies in, the xcframework (its
# own key) and Xcode. Equal key: the layer's DerivedData products are this
# commit's, the job runs them with test-without-building.
app_key() {
	{
		git rev-parse HEAD:mobile/ios HEAD:scripts/ios-build.sh HEAD:testdata/vectors HEAD:LICENSE
		.github/scripts/ios-bind-key.sh
		xcodebuild -version
	} | shasum | cut -c1-16
}

build() {
	local dir=$1 key udid name
	mkdir -p "$dir"
	rm -f "$dir/layer.env"
	.github/scripts/git-mtime.sh
	go mod download
	# gomobile/gobind at the version go.sum pins (as the jobs install them).
	go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
	gomobile init
	go build ./... || echo "mac-layer: go build ./... failed (only less warm)"
	key=$(.github/scripts/ios-bind-key.sh)
	FORCE=1 scripts/ios-build.sh bind
	rm -rf "${dir:?}/NvoltCore.xcframework"
	cp -cRp "$XCFW" "$dir/"
	for name in "${SIMS[@]}"; do
		udid=$(SIM_NAME=$name scripts/ios-build.sh sim-udid)
		echo "simulator $name: $udid (first boot)"
		xcrun simctl boot "$udid" >/dev/null 2>&1 || true
		xcrun simctl bootstatus "$udid" >/dev/null
		if [ "$name" = "${SIMS[0]}" ]; then
			SIM_UDID=$udid DERIVED_DATA="$dir/DerivedData" scripts/ios-build.sh sim-build
		fi
		xcrun simctl shutdown "$udid"
	done
	xcrun simctl shutdown all   # a job VM boots only the simulator it needs
	{
		echo "LAYER_BIND_KEY=$key"
		echo "LAYER_APP_KEY=$(app_key)"
		echo "LAYER_GO=$(go env GOVERSION)"
		echo "LAYER_SHA=$(git rev-parse HEAD)"
		echo "LAYER_WORKSPACE=$PWD"
	} >"$dir/layer.env.tmp"
	mv "$dir/layer.env.tmp" "$dir/layer.env"
	cat "$dir/layer.env"
}

use() {
	local env=${VANLID_LAYER:?}/layer.env key want hit=false
	want=$(sed -n 's/^LAYER_BIND_KEY=//p' "$env")
	xcodebuild -version
	xcodegen --version
	key=$(.github/scripts/ios-bind-key.sh)
	if [ "$key" = "$want" ]; then
		mkdir -p "$(dirname "$XCFW")"
		rm -rf "$XCFW"
		cp -cRp "$VANLID_LAYER/NvoltCore.xcframework" "$XCFW"
		touch "$XCFW"   # newer than every Go source: scripts/ios-build.sh does not bind again
		hit=true
		echo "xcframework from the warm layer ($key)"
	else
		echo "xcframework: layer key $want, this commit $key: binding"
	fi
	echo "bind-hit=$hit" >>"$GITHUB_OUTPUT"
	# DerivedData holds absolute source paths: only for the workspace it was
	# built in (runner slot 1); not shared by two jobs at once.
	if [ "$PWD" = "$(sed -n 's/^LAYER_WORKSPACE=//p' "$env")" ]; then
		echo "CI_DERIVED_DATA=$VANLID_LAYER/DerivedData" >>"$GITHUB_ENV"
		echo "DerivedData from the warm layer"
		want=$(sed -n 's/^LAYER_APP_KEY=//p' "$env")
		key=$(app_key)
		if [ "$hit" = true ] && [ "$key" = "$want" ]; then
			echo "IOS_PREBUILT=1" >>"$GITHUB_ENV"
			echo "build products of this commit in the layer ($key): tests without building"
		else
			echo "app key: layer ${want:-none}, this commit $key: incremental build"
		fi
	fi
}

case "${1:-}" in
build) build "${2:?usage: $0 build DIR}" ;;
use) use ;;
*) sed -n '2,/^set -e/p' "$0" | sed -e '/^set -e/d' -e 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
