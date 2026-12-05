#!/usr/bin/env bash
# Unit test for eol-watch.sh against saved API / repo-file fixtures (no network).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; fx="$here/testdata/eol-watch"
out=$(mktemp -d)
EOL_API_DIR="$fx/api" EOL_MAVEN_DIR="$fx/maven" EOL_GOLIST_FILE="$fx/golist.json" \
  EOL_REPO_ROOT="$fx/repo" EOL_TODAY=2026-12-05 "$here/eol-watch.sh" check "$out" > "$out/log"
titles=$(for t in "$out"/*.title; do cat "$t"; echo; done | sort)
fail=0
has()  { if grep -qxF -- "$1" <<<"$titles"; then echo "ok   - $1"; else echo "FAIL - missing: $1"; fail=1; fi; }
hasnt(){ if grep -qxF -- "$1" <<<"$titles"; then echo "FAIL - unexpected: $1"; fail=1; else echo "ok   - absent: $1"; fi; }
has   "eol-watch: Kotlin 2.2.20"                        # cycle EOL since 2025-12-16
has   "eol-watch: Gradle 8.14.3"                        # newer 8.14.8 in cycle
has   "eol-watch: Go 1.26.9"                             # newer 1.26.11 in cycle
hasnt "eol-watch: Go 1.27.4"                            # current
has   "eol-watch: Go (go.mod minimum) 1.25.0"           # 1.25 EOL since 2026-08-19
has   "eol-watch: CI runner Ubuntu 20.04"               # EOL
hasnt "eol-watch: CI runner Ubuntu 24.04"
has   "eol-watch: androidx.compose:compose-bom 2025.09.00"        # >6 months
has   "eol-watch: androidx.camera:camera-camera2 1.4.2"           # minor line behind
hasnt "eol-watch: androidx.biometric:biometric 1.2.0"             # only a patch behind
has   "eol-watch: com.android.tools.build:gradle 8.13.2"          # major line behind
has   "eol-watch: Go module example.com/old v1.0.0"
hasnt "eol-watch: Go module example.com/fresh v1.0.0"
hasnt "eol-watch: Go module example.com/ind v1.0.0"
f=$(grep -lxF "eol-watch: Kotlin 2.2.20" "$out"/*.title); b="${f%.title}"
[[ "$(cat "$b.label")" == security ]] && echo "ok   - Kotlin label security" || { echo "FAIL label"; fail=1; }
grep -q "end of life since 2025-12-16" "$b.body" && echo "ok   - Kotlin body" || { echo "FAIL body"; fail=1; }
exit $fail
