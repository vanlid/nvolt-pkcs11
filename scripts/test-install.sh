#!/bin/sh
# Tests install.sh's asset-name selection and checksum lookup with stubbed
# downloads (no network). Run: sh scripts/test-install.sh
set -u
cd "$(dirname "$0")/.." || exit 1

fail=0
pass=0

# run_case NAME AVAILABLE_ASSETS EXPECTED_ASSET OS [SUMS]
#   AVAILABLE_ASSETS: space-separated asset names the fake release serves.
#   EXPECTED_ASSET: name download_binary must pick ("FAIL" = must error out).
#   SUMS: "ok" (default), "missing" (no SHA256SUMS) or "bad" (wrong hashes).
run_case() {
    name="$1" avail="$2" want="$3" os="$4" sums="${5:-ok}"
    out=$(
        PQVOLT_INSTALL_SOURCED=1
        PQVOLT_TAG=v0.0.0-test
        export PQVOLT_INSTALL_SOURCED PQVOLT_TAG
        . ./install.sh
        TMP_DIR=$(mktemp -d) || exit 1
        trap 'rm -rf "$TMP_DIR"' EXIT
        # Fake release: serves AVAILABLE_ASSETS and a SHA256SUMS listing them.
        http_get() {
            f=$(basename "$1")
            for a in $avail; do
                if [ "$a" = "$f" ]; then
                    printf 'binary %s\n' "$a" > "$2"
                    echo 200
                    return 0
                fi
            done
            echo 404
        }
        fetch() {
            [ "$(basename "$1")" = "SHA256SUMS" ] || return 1
            [ "$sums" != missing ] || return 1
            : > "$2"
            for a in $avail; do
                sum=$(printf 'binary %s\n' "$a" | shasum -a 256 | awk '{print $1}')
                [ "$sums" != bad ] || sum=$(printf 'other\n' | shasum -a 256 | awk '{print $1}')
                printf '%s  %s\n' "$sum" "$a" >> "$2"
            done
        }
        download_binary "$os" amd64 2>/dev/null || exit 1
        verify_checksum "$ASSET" 2>/dev/null || exit 1
        [ -f "${TMP_DIR}/${ASSET}" ] || exit 1
        echo "$ASSET"
    )
    status=$?
    if [ "$want" = "FAIL" ]; then
        if [ $status -ne 0 ]; then
            pass=$((pass + 1))
        else
            echo "FAIL $name: expected an error, got asset '$out'"
            fail=$((fail + 1))
        fi
        return
    fi
    if [ $status -eq 0 ] && [ "$out" = "$want" ]; then
        pass=$((pass + 1))
    else
        echo "FAIL $name: want '$want', got '$out' (exit $status)"
        fail=$((fail + 1))
    fi
}

run_case "pqvolt release" "pqvolt-linux-amd64 nvolt-linux-amd64" pqvolt-linux-amd64 linux
run_case "pre-rename release falls back to nvolt" "nvolt-linux-amd64 nvolt-linux-amd64-tpm-static" nvolt-linux-amd64 linux
run_case "windows pre-rename release" "nvolt-windows-amd64.exe" nvolt-windows-amd64.exe windows
run_case "windows pqvolt release" "pqvolt-windows-amd64.exe" pqvolt-windows-amd64.exe windows
run_case "no binary for platform" "pqvolt-darwin-arm64" FAIL linux
# Fail closed (review M1): no SHA256SUMS or a wrong hash never installs.
run_case "no SHA256SUMS" "pqvolt-linux-amd64" FAIL linux missing
run_case "checksum mismatch" "pqvolt-linux-amd64" FAIL linux bad

# The real http_get/fetch/verify_checksum against a fake curl on PATH.
# fake_curl MODE: "ok" serves the file, "404" a missing file, "truncated"
# writes part of the body and exits 18 after a 200 status line (what curl
# does when the connection closes before Content-Length).
FAKE_ROOT=$(mktemp -d) || exit 1
trap 'rm -rf "$FAKE_ROOT"' EXIT
mkdir "$FAKE_ROOT/bin" "$FAKE_ROOT/nohash"
cat > "$FAKE_ROOT/bin/curl" <<'FAKE'
#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        https://*) url="$1" ;;
    esac
    shift
done
body="binary ${url##*/}"
case "${url##*/}" in
    SHA256SUMS)
        printf '%s  %s\n' "$GOOD_SUM" pqvolt-linux-amd64 > "$out"
        exit 0 ;;
esac
case "$FAKE_CURL_MODE" in
    ok) printf '%s\n' "$body" > "$out"; printf 200; exit 0 ;;
    404) printf 404; exit 0 ;;
    truncated) printf 'bin' > "$out"; printf 200; exit 18 ;;
esac
exit 2
FAKE
chmod +x "$FAKE_ROOT/bin/curl"
GOOD_SUM=$(printf 'binary pqvolt-linux-amd64\n' | shasum -a 256 | awk '{print $1}')
export GOOD_SUM
# A PATH with the tools install.sh needs but no sha256sum/shasum.
for t in awk basename cat dirname mktemp rm; do
    ln -s "$(command -v $t)" "$FAKE_ROOT/nohash/$t"
done
ln -s "$FAKE_ROOT/bin/curl" "$FAKE_ROOT/nohash/curl"

# real_case NAME MODE PATH WANT: download_binary + verify_checksum with the
# real functions; WANT is the asset or FAIL.
real_case() {
    out=$(
        PQVOLT_INSTALL_SOURCED=1 PQVOLT_TAG=v0.0.0-test FAKE_CURL_MODE="$2"
        export PQVOLT_INSTALL_SOURCED PQVOLT_TAG FAKE_CURL_MODE
        . ./install.sh
        TMP_DIR="$FAKE_ROOT/tmp.$$"
        mkdir -p "$TMP_DIR" || exit 1
        PATH="$3"
        download_binary linux amd64 2>/dev/null || exit 1
        verify_checksum "$ASSET" 2>/dev/null || exit 1
        echo "$ASSET"
    )
    status=$?
    rm -rf "$FAKE_ROOT/tmp.$$"
    if [ "$4" = FAIL ]; then
        if [ $status -ne 0 ]; then pass=$((pass + 1)); else echo "FAIL $1: expected an error, got '$out'"; fail=$((fail + 1)); fi
    elif [ $status -eq 0 ] && [ "$out" = "$4" ]; then
        pass=$((pass + 1))
    else
        echo "FAIL $1: want '$4', got '$out' (exit $status)"
        fail=$((fail + 1))
    fi
}
real_case "real curl path: ok" ok "$FAKE_ROOT/bin:$PATH" pqvolt-linux-amd64
real_case "real curl path: truncated body refused" truncated "$FAKE_ROOT/bin:$PATH" FAIL
real_case "real curl path: 404 for both names" 404 "$FAKE_ROOT/bin:$PATH" FAIL
real_case "no sha256 tool refuses" ok "$FAKE_ROOT/nohash" FAIL

# http_get itself: a transfer curl reports as failed is "000", not the 200
# from the status line (the caller then stops).
http_code() {
    (
        PQVOLT_INSTALL_SOURCED=1 FAKE_CURL_MODE="$1"
        export PQVOLT_INSTALL_SOURCED FAKE_CURL_MODE
        . ./install.sh
        PATH="$FAKE_ROOT/bin:$PATH"
        http_get https://example.invalid/pqvolt-linux-amd64 "$FAKE_ROOT/http_get.out" 2>/dev/null
    )
}
for m in "ok 200" "404 404" "truncated 000"; do
    set -- $m
    got=$(http_code "$1")
    if [ "$got" = "$2" ]; then pass=$((pass + 1)); else echo "FAIL http_get $1: want $2, got '$got'"; fail=$((fail + 1)); fi
done

# install_names TAG OS: the install name and the alias install_binary makes
# (stubbed file operations, temp INSTALL_DIR).
install_names() {
    (
        PQVOLT_INSTALL_SOURCED=1
        PQVOLT_TAG=$1
        export PQVOLT_INSTALL_SOURCED PQVOLT_TAG
        . ./install.sh
        INSTALL_DIR=$(mktemp -d) || exit 1
        SRC_DIR=$(mktemp -d) || exit 1
        trap 'rm -rf "$INSTALL_DIR" "$SRC_DIR"' EXIT
        src="$SRC_DIR/src"
        echo bin > "$src"
        install_binary "$src" "$2" 2>/dev/null || exit 1
        (cd "$INSTALL_DIR" && ls -A | tr '\n' ' ')
    )
}
check_names() {
    got=$(install_names "$1" "$2")
    if [ "$got" = "$3" ]; then
        pass=$((pass + 1))
    else
        echo "FAIL install names for $1/$2: want '$3', got '$got'"
        fail=$((fail + 1))
    fi
}
check_names latest linux "nvolt pqvolt "
check_names v1.0.25.3-rc1 linux "nvolt pqvolt "
check_names dev linux "pqvolt-dev "
check_names dev windows "pqvolt-dev.exe "
check_names latest windows "nvolt.exe pqvolt.exe "

# download_se_helper (macOS, U16): 200 = the asset, 404 = none (older
# release, a note), anything else stops the install.
se_case() {
    out=$(
        PQVOLT_INSTALL_SOURCED=1 PQVOLT_TAG=v0.0.0-test CODE="$1"
        export PQVOLT_INSTALL_SOURCED PQVOLT_TAG CODE
        . ./install.sh
        TMP_DIR=$(mktemp -d) || exit 1
        trap 'rm -rf "$TMP_DIR"' EXIT
        http_get() { [ "$CODE" = 200 ] && echo x > "$2"; echo "$CODE"; }
        download_se_helper arm64 2>/dev/null || exit 1
        echo "asset=$SE_ASSET"
    )
    status=$?
    if [ "$2" = FAIL ]; then
        if [ $status -ne 0 ]; then pass=$((pass + 1)); else echo "FAIL se helper $1: expected an error, got '$out'"; fail=$((fail + 1)); fi
    elif [ $status -eq 0 ] && [ "$out" = "$2" ]; then
        pass=$((pass + 1))
    else
        echo "FAIL se helper $1: want '$2', got '$out' (exit $status)"
        fail=$((fail + 1))
    fi
}
se_case 200 "asset=pqvolt-se-darwin-arm64"
se_case 404 "asset="
se_case 500 FAIL
se_case 000 FAIL

echo "install.sh tests: $pass passed, $fail failed"
[ $fail -eq 0 ]
