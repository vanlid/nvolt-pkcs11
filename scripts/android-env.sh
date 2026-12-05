#!/bin/sh
# Installs what the Android app build needs into $ANDROID_HOME, idempotently:
# SDK platform 36, build-tools 36.0.0, platform-tools and the NDK gomobile
# uses. Fast no-op when everything is present.
#
#   scripts/android-env.sh --check   only report what is missing (CI): prints the
#       missing package directories; with GITHUB_OUTPUT also writes `paths`
#       (multi-line) and `key` (the missing package names, "" when none), so
#       ci.yml restores a cache of exactly the missing packages.
#
# Needs: sdkmanager on PATH (brew install --cask android-commandlinetools) or
# under $ANDROID_HOME/cmdline-tools/latest/bin; a JDK (JAVA_HOME).
set -eu

: "${ANDROID_HOME:?set ANDROID_HOME (e.g. ~/dev/android-sdk)}"
NDK_VERSION=28.2.13676358
PACKAGES="platforms;android-36 build-tools;36.0.0 platform-tools ndk;$NDK_VERSION"

# A package is installed when its directory has a source.properties.
dir_of() {
	echo "$ANDROID_HOME/$(echo "$1" | tr ';' '/')"
}

missing=""
for p in $PACKAGES; do
	[ -f "$(dir_of "$p")/source.properties" ] || missing="$missing $p"
done

if [ "${1:-}" = --check ]; then
	# shellcheck disable=SC2086 # collapse the leading space
	key=$(echo $missing | tr ' ;' '+_')
	echo "android-env: missing:${missing:- nothing}"
	if [ -n "${GITHUB_OUTPUT:-}" ]; then
		{
			echo "key=$key"
			echo "paths<<ANDROID_ENV_PATHS"
			for p in $missing; do dir_of "$p"; done
			echo "ANDROID_ENV_PATHS"
		} >>"$GITHUB_OUTPUT"
	fi
	exit 0
fi

if [ -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]; then
	sdkmanager="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
elif command -v sdkmanager >/dev/null 2>&1; then
	sdkmanager=$(command -v sdkmanager)
else
	echo "android-env: sdkmanager not found (brew install --cask android-commandlinetools)" >&2
	exit 1
fi

if [ -n "$missing" ]; then
	mkdir -p "$ANDROID_HOME"
	yes | "$sdkmanager" --sdk_root="$ANDROID_HOME" --licenses >/dev/null
	# shellcheck disable=SC2086 # word splitting intended: one arg per package
	"$sdkmanager" --sdk_root="$ANDROID_HOME" $missing
	# CI: tells the workflow to save the SDK cache (nothing to save when the
	# runner image already had every package).
	if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "installed=true" >>"$GITHUB_OUTPUT"; fi
fi

echo "android-env: ready in $ANDROID_HOME"
echo "  export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/$NDK_VERSION"
