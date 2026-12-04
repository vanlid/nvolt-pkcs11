#!/bin/sh
# Builds libgojni for the host JVM (macOS/Linux) from ./pkg/mobile, so JVM unit
# tests (VectorsTest) can call the gomobile Java classes without a device. The
# .aar only carries Android .so files; this produces the same gobind glue built
# with -buildmode=c-shared for the host.
#
# Usage: host-jni.sh <out-dir>   (writes <out-dir>/libgojni.{dylib,so})
# Needs: go, gobind (~/go/bin), JAVA_HOME (JDK with include/jni.h).
set -eu

out=${1:?usage: host-jni.sh <out-dir>}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
export PATH="$PATH:${GOPATH:-$HOME/go}/bin"
: "${JAVA_HOME:?JAVA_HOME must point at a JDK}"

mkdir -p "$out"
out=$(cd "$out" && pwd)
# The glue is package main and must live inside the nvolt module to import
# pkg/mobile; a "_" directory is skipped by `go build ./...` wildcards.
work="$repo/mobile/android/build/_hostjni"
rm -rf "$work"
mkdir -p "$work/gen" "$work/include/android"

(cd "$repo" && gobind -lang=go,java -outdir "$work/gen" ./pkg/mobile)

pkg="$work/gobind"
mv "$work/gen/src/gobind" "$pkg"
# GOOS file-name constraints would drop *_android.{go,c} on the host.
for f in "$pkg"/*_android.go "$pkg"/*_android.c; do
	mv "$f" "${f%_android.*}_hostjni.${f##*.}"
done
# Use the Android (JNI) seq header on every host OS, not the darwin (ObjC) one.
sed -e 's/^\/\/ #cgo android CFLAGS: -D__GOBIND_ANDROID__$/\/\/ #cgo CFLAGS: -D__GOBIND_ANDROID__/' \
	-e '/^\/\/ #cgo darwin CFLAGS: -D__GOBIND_DARWIN__$/d' "$pkg/seq.go" >"$pkg/seq.go.new"
mv "$pkg/seq.go.new" "$pkg/seq.go"
grep -q '^// #cgo CFLAGS: -D__GOBIND_ANDROID__$' "$pkg/seq.go" || {
	echo "host-jni: gobind seq.go layout changed; update this script" >&2
	exit 1
}
# No liblog on the host: drop -llog and route __android_log_print to stderr.
# Desktop jni.h declares AttachCurrentThread(void **) where Android's takes
# JNIEnv **: harmless, so drop -Werror (the warning is silenced below).
sed -e '/^\/\/#cgo LDFLAGS: -llog$/d' -e '/^\/\/#cgo CFLAGS: -Werror$/d' "$pkg/seq_hostjni.go" >"$pkg/seq_hostjni.go.new"
mv "$pkg/seq_hostjni.go.new" "$pkg/seq_hostjni.go"
cat >"$work/include/android/log.h" <<'EOF'
#pragma once
#include <stdio.h>
enum { ANDROID_LOG_INFO = 4, ANDROID_LOG_FATAL = 7 };
#define __android_log_print(prio, tag, ...) \
	(fprintf(stderr, "%s: ", tag), fprintf(stderr, __VA_ARGS__), fputc('\n', stderr))
EOF

case "$(uname -s)" in
Darwin) lib=libgojni.dylib; os=darwin ;;
*) lib=libgojni.so; os=linux ;;
esac
# Quoted: the repo may live under a path with spaces (go splits CGO_CFLAGS
# like a shell would).
inc="'-I$JAVA_HOME/include' '-I$work/include' -Wno-incompatible-pointer-types"
[ -d "$JAVA_HOME/include/$os" ] && inc="$inc '-I$JAVA_HOME/include/$os'"

(cd "$repo" && CGO_ENABLED=1 CGO_CFLAGS="$inc" \
	go build -buildmode=c-shared -o "$out/$lib" ./mobile/android/build/_hostjni/gobind)
rm -f "$out/libgojni.h"
echo "host-jni: $out/$lib"
