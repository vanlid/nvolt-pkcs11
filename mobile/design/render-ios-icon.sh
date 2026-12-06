#!/usr/bin/env bash
# Renders mobile/design/pqvolt-icon.svg (the single icon source shared with
# Android) into the iOS asset catalog: one 1024x1024 universal AppIcon PNG,
# opaque (no alpha). Re-run after changing the SVG and commit the PNG.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/../ios/Nvolt/Resources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
mkdir -p "$(dirname "$OUT")"
# AppKit's SVG renderer ignores paint-order, so draw the outlined bolt twice
# (dark stroke first, then the fill) in a temporary copy of the SVG.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
python3 - "$HERE/pqvolt-icon.svg" "$TMP/icon.svg" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
def split(m):
    d, fill, stroke, w = m.group(1), m.group(2), m.group(3), m.group(4)
    return ('<path d="%s" fill="none" stroke="%s" stroke-width="%s" stroke-linejoin="round"/>'
            '<path d="%s" fill="%s"/>' % (d, stroke, w, d, fill))
s, n = re.subn(r'<path d="([^"]+)" fill="(#\w+)" stroke="(#\w+)" stroke-width="([\d.]+)" stroke-linejoin="round" paint-order="stroke"\s*/>', split, s)
if n != 1:
    sys.exit("expected exactly one paint-order path")
open(sys.argv[2], "w").write(s)
PY
swift "$HERE/render-ios-icon.swift" "$TMP/icon.svg" "$OUT"
# Fail if the PNG still has an alpha channel.
if sips -g hasAlpha "$OUT" | grep -q 'hasAlpha: yes'; then
	echo "error: $OUT has an alpha channel" >&2
	exit 1
fi
sips -g pixelWidth -g pixelHeight "$OUT" >&2
