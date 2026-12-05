#!/usr/bin/env bash
# Renders mobile/design/pqvolt-icon.svg (the single icon source shared with
# Android) into the iOS asset catalog: one 1024x1024 universal AppIcon PNG,
# opaque (no alpha). Re-run after changing the SVG and commit the PNG.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/../ios/Nvolt/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
mkdir -p "$(dirname "$OUT")"
swift "$HERE/render-ios-icon.swift" "$HERE/pqvolt-icon.svg" "$OUT"
# Fail if the PNG still has an alpha channel.
if sips -g hasAlpha "$OUT" | grep -q 'hasAlpha: yes'; then
	echo "error: $OUT has an alpha channel" >&2
	exit 1
fi
sips -g pixelWidth -g pixelHeight "$OUT" >&2
