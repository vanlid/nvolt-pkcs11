#!/usr/bin/env bash
# Cache key of the iOS gomobile xcframework (mobile/ios/build/NvoltCore.xcframework),
# printed as mobile-xcframework-v1-<hex>. One place for the rule, used by the
# ios / ios-ui jobs (GitHub cache key), by .github/scripts/mac-layer.sh when it
# bakes the xcframework into a vanlid-mac warm VM layer, and when a job checks
# whether the baked one fits its commit.
#
# The xcframework is a pure function of the Go sources pkg/mobile imports,
# go.mod/go.sum (gomobile itself), Go, Xcode + its SDKs and the bind command
# (scripts/ios-build.sh: targets, -iosversion); mobile-bind-key.sh hashes those.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
label="ios,iossimulator $(xcodebuild -version | tr '\n' ' ') iphoneos=$(xcrun --sdk iphoneos --show-sdk-version) iphonesimulator=$(xcrun --sdk iphonesimulator --show-sdk-version)"
echo "mobile-xcframework-v1-$(.github/scripts/mobile-bind-key.sh "$label" scripts/ios-build.sh)"
