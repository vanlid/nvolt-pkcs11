#!/bin/sh
# Tests install.sh's asset-name selection and checksum lookup with stubbed
# downloads (no network). Run: sh scripts/test-install.sh
set -u
cd "$(dirname "$0")/.." || exit 1

fail=0
pass=0

# run_case NAME AVAILABLE_ASSETS EXPECTED_ASSET OS
#   AVAILABLE_ASSETS: space-separated asset names the fake release serves.
#   EXPECTED_ASSET: name download_binary must pick ("FAIL" = must error out).
run_case() {
    name="$1" avail="$2" want="$3" os="$4"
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
            : > "$2"
            for a in $avail; do
                sum=$(printf 'binary %s\n' "$a" | shasum -a 256 | awk '{print $1}')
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

# install_names TAG OS: the install name and the alias install_binary makes
# (stubbed file operations, temp INSTALL_DIR).
install_names() {
    (
        PQVOLT_INSTALL_SOURCED=1
        PQVOLT_TAG=$1
        export PQVOLT_INSTALL_SOURCED PQVOLT_TAG
        . ./install.sh
        INSTALL_DIR=$(mktemp -d) || exit 1
        trap 'rm -rf "$INSTALL_DIR"' EXIT
        src="$INSTALL_DIR/.src"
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

echo "install.sh tests: $pass passed, $fail failed"
[ $fail -eq 0 ]
