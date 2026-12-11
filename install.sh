#!/bin/sh
set -e

# pqvolt installer — downloads the PKCS#11 build from GitHub Releases.
# pqvolt is based on nvolt by iluxav; the installer also creates an `nvolt`
# alias (a symlink to pqvolt; a copy on Windows) so existing scripts and docs
# that call `nvolt` keep working.
#
# Usage: curl -fsSL https://raw.githubusercontent.com/pqvolt/pqvolt/dist/install.sh | sh
#   PQVOLT_TAG=dev  ->  install the rolling development build instead of the
#                       latest stable release (NVOLT_TAG is accepted too). It is
#                       installed as pqvolt-dev, without the nvolt alias:
#                       `pqvolt-dev self-update` follows the dev builds, while
#                       pqvolt (and nvolt) follow releases. The install name is
#                       what self-update goes by.
#   PQVOLT_INSTALL_DIR=<dir>  ->  install somewhere other than /usr/local/bin
#                       (NVOLT_INSTALL_DIR is accepted too).
# macOS: also installs pqvolt-se, the Secure Enclave helper (release asset
# pqvolt-se-darwin-<arch>, checksum-verified like pqvolt), next to pqvolt,
# where pqvolt looks for it. `pqvolt self-update` replaces it there too. A
# release without it (before 1.0.25.3-rc1) installs pqvolt only, with a note.
# PQVOLT_* wins over NVOLT_* when both are set.

REPO="pqvolt/pqvolt"
TAG="${PQVOLT_TAG:-${NVOLT_TAG:-latest}}"
if [ "$TAG" = "latest" ]; then
    # GitHub's /releases/latest/ resolves to the newest NON-prerelease release
    # (the -p11 stable builds; the rolling `dev` build is a prerelease).
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi
INSTALL_DIR="${PQVOLT_INSTALL_DIR:-${NVOLT_INSTALL_DIR:-/usr/local/bin}}"
BINARY_NAME="pqvolt"  # release asset base name
SE_HELPER="pqvolt-se" # macOS Secure Enclave helper: install name; asset pqvolt-se-darwin-<arch>
ALIAS_NAME="nvolt"    # alias install name, and the asset name before the rename
INSTALL_NAME="pqvolt" # installed as
MAKE_ALIAS=1
if [ "$TAG" = "dev" ]; then
    INSTALL_NAME="pqvolt-dev"
    MAKE_ALIAS=0
fi

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() {
    printf "${GREEN}[INFO]${NC} %s\n" "$1" >&2
}

warn() {
    printf "${YELLOW}[WARN]${NC} %s\n" "$1" >&2
}

error() {
    printf "${RED}[ERROR]${NC} %s\n" "$1" >&2
    exit 1
}

# Detect OS
detect_os() {
    OS="$(uname -s)"
    case "$OS" in
        Linux*)     OS="linux" ;;
        Darwin*)    OS="darwin" ;;
        MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
        *)          error "Unsupported operating system: $OS" ;;
    esac
    echo "$OS"
}

# Detect architecture
detect_arch() {
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64)   ARCH="amd64" ;;
        aarch64|arm64)  ARCH="arm64" ;;
        *)              error "Unsupported architecture: $ARCH" ;;
    esac
    echo "$ARCH"
}

# Release asset name: <base>-<os>-<arch>[.exe], base pqvolt or (older
# releases, before the rename) nvolt.
asset_name() {
    local name="$1-$2-$3"
    if [ "$2" = "windows" ]; then
        name="${name}.exe"
    fi
    echo "$name"
}

# Downloads are https only (also after redirects) and fail closed: a curl or
# wget error (404, TLS, a connection cut halfway) is a failed download.
fetch() {
    if command -v curl > /dev/null 2>&1; then
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$1" -o "$2"
    elif command -v wget > /dev/null 2>&1; then
        wget -q "$1" -O "$2"
    else
        error "Neither curl nor wget found. Please install one of them and try again."
    fi
}

# http_get URL FILE: download URL to FILE and print the HTTP status code
# ("000" when the request itself failed). wget cannot report the code, so
# any server error is reported as 404 there (it only enables the fallback).
# A transfer that curl reports as failed (exit status other than 0, e.g. 18
# for a body shorter than its Content-Length) is "000" whatever the status
# line said, so a truncated download is never installed.
http_get() {
    if command -v curl > /dev/null 2>&1; then
        local code rc
        rc=0
        code=$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -sSL -o "$2" -w '%{http_code}' "$1") || rc=$?
        if [ "$rc" -ne 0 ]; then
            echo "000"
        else
            echo "$code"
        fi
    elif command -v wget > /dev/null 2>&1; then
        if wget -q "$1" -O "$2"; then
            echo "200"
        elif [ $? -eq 8 ]; then
            echo "404"
        else
            echo "000"
        fi
    else
        error "Neither curl nor wget found. Please install one of them and try again."
    fi
}

# download_binary OS ARCH: download the release binary into $TMP_DIR and set
# ASSET to the name actually downloaded. Releases before the pqvolt rename
# (including the current `latest` until the first pqvolt -p11 release, and
# any older NVOLT_TAG) only ship nvolt-<os>-<arch>: on a 404 for the pqvolt
# name, retry that.
download_binary() {
    local name url code
    for name in "$(asset_name "$BINARY_NAME" "$1" "$2")" "$(asset_name "$ALIAS_NAME" "$1" "$2")"; do
        url="${BASE_URL}/${name}"
        info "Downloading ${url}..."
        code=$(http_get "$url" "${TMP_DIR}/${name}")
        case "$code" in
            200)
                ASSET="$name"
                return 0
                ;;
            404)
                rm -f "${TMP_DIR}/${name}"
                warn "${name} not found in this release"
                ;;
            *)
                error "Failed to download ${url} (HTTP ${code})"
                ;;
        esac
    done
    error "Failed to download binary: no pqvolt or nvolt asset for ${1}-${2} in this release"
}

# Verify the binary against the release's SHA256SUMS. Fails closed: no
# SHA256SUMS, no line for the asset, no sha256 tool or a mismatch all stop the
# install (a truncated download fails here too).
verify_checksum() {
    local binary_file="$1"

    # One SHA256SUMS per install (pqvolt and pqvolt-se are checked against
    # the same one).
    if [ ! -f "${TMP_DIR}/SHA256SUMS" ]; then
        fetch "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS" 2>/dev/null ||
            { rm -f "${TMP_DIR}/SHA256SUMS"; error "Could not download SHA256SUMS: the download cannot be verified, not installing"; }
    fi

    # Exact file-name match: a prefix match would also pick up the
    # -tpm-static / -no-pkcs11-static lines for the same os/arch.
    local line
    line=$(awk -v f="$binary_file" '$2 == f || $2 == "*" f' "${TMP_DIR}/SHA256SUMS")
    if [ -z "$line" ]; then
        error "No checksum for ${binary_file} in SHA256SUMS"
    fi

    if command -v sha256sum > /dev/null 2>&1; then
        info "Verifying checksum..."
        (cd "$TMP_DIR" && echo "$line" | sha256sum -c - >&2) || error "Checksum verification failed"
    elif command -v shasum > /dev/null 2>&1; then
        info "Verifying checksum..."
        (cd "$TMP_DIR" && echo "$line" | shasum -a 256 -c - >&2) || error "Checksum verification failed"
    else
        error "sha256sum/shasum not found: cannot verify the download, not installing"
    fi
}

# download_se_helper ARCH (macOS): download pqvolt-se-darwin-ARCH into
# $TMP_DIR and set SE_ASSET to its name, or to "" when the release has none
# (a release before 1.0.25.3-rc1). Any other failure stops the install.
download_se_helper() {
    local name url code
    name="${SE_HELPER}-darwin-$1"
    url="${BASE_URL}/${name}"
    info "Downloading ${url}..."
    code=$(http_get "$url" "${TMP_DIR}/${name}")
    case "$code" in
        200) SE_ASSET="$name" ;;
        404)
            rm -f "${TMP_DIR}/${name}"
            SE_ASSET=""
            warn "${name} not found in this release: installing pqvolt without the Secure Enclave helper (build it with make pqvolt-se for --secure-enclave)"
            ;;
        *) error "Failed to download ${url} (HTTP ${code})" ;;
    esac
}

# install_se_helper SRC: install the verified helper as INSTALL_DIR/pqvolt-se
# (replacing an older one there).
install_se_helper() {
    as_installer install -m 0755 "$1" "${INSTALL_DIR}/${SE_HELPER}" || error "Failed to install ${SE_HELPER}"
    info "Installed ${INSTALL_DIR}/${SE_HELPER} (Secure Enclave helper)"
}

# Run a command, with sudo when INSTALL_DIR is not writable.
as_installer() {
    if [ -w "$INSTALL_DIR" ]; then
        "$@"
    elif command -v sudo > /dev/null 2>&1; then
        sudo "$@"
    else
        error "Cannot write to ${INSTALL_DIR} and sudo is not available"
    fi
}

# Install binary (as INSTALL_NAME) + the nvolt alias (not for pqvolt-dev)
install_binary() {
    local src="$1"
    local os="$2"
    local name="$INSTALL_NAME"
    local alias="$ALIAS_NAME"
    if [ "$os" = "windows" ]; then
        name="${name}.exe"
        alias="${alias}.exe"
    fi
    local install_path="${INSTALL_DIR}/${name}"

    if [ ! -w "$INSTALL_DIR" ]; then
        info "Installing to ${install_path} (requires sudo)..."
    else
        info "Installing to ${install_path}..."
    fi
    # install(1), not mv: with sudo the binary is then owned by root, not by
    # the user who downloaded it (user-level malware could replace it).
    as_installer install -m 0755 "$src" "$install_path" || error "Failed to install binary"

    # `nvolt` alias. Replaces an older nvolt binary at the same place.
    if [ "$MAKE_ALIAS" != 1 ]; then
        info "Installed as ${name} (dev build; no nvolt alias)"
        return 0
    fi
    if [ "$os" = "windows" ]; then
        # Symlinks need admin/developer mode on Windows: use a copy.
        as_installer cp -f "$install_path" "${INSTALL_DIR}/${alias}" || error "Failed to create the nvolt alias"
    else
        as_installer rm -f "${INSTALL_DIR}/${alias}"
        as_installer ln -s "$name" "${INSTALL_DIR}/${alias}" || error "Failed to create the nvolt alias"
    fi
    info "Created ${INSTALL_DIR}/${alias} (alias of pqvolt)"
}

# Main installation
main() {
    info "Installing pqvolt..."

    OS=$(detect_os)
    ARCH=$(detect_arch)
    info "Detected OS: ${OS}, Architecture: ${ARCH}"

    TMP_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t pqvolt)
    trap 'rm -rf "$TMP_DIR"' EXIT

    download_binary "$OS" "$ARCH"
    verify_checksum "$ASSET"
    # Both files are downloaded and verified before anything is installed.
    SE_ASSET=""
    if [ "$OS" = "darwin" ]; then
        download_se_helper "$ARCH"
        if [ -n "$SE_ASSET" ]; then
            verify_checksum "$SE_ASSET"
        fi
    fi
    install_binary "${TMP_DIR}/${ASSET}" "$OS"
    if [ -n "$SE_ASSET" ]; then
        install_se_helper "${TMP_DIR}/${SE_ASSET}"
    fi

    # Verify installation. The version comes from the binary just installed,
    # not from the first pqvolt on PATH (that can be an older install).
    local installed="${INSTALL_DIR}/${INSTALL_NAME}"
    if [ "$OS" = "windows" ]; then
        installed="${installed}.exe"
    fi
    if [ "$MAKE_ALIAS" = 1 ]; then
        info "pqvolt installed successfully (nvolt works too)!"
    else
        info "${INSTALL_NAME} installed successfully!"
    fi
    info "Version: $("$installed" --version 2>&1 || echo 'unknown')"
    local on_path
    on_path=$(command -v "$INSTALL_NAME" 2> /dev/null || true)
    if [ -z "$on_path" ]; then
        warn "${INSTALL_NAME} installed but not found in PATH. You may need to add ${INSTALL_DIR} to your PATH"
    elif [ "$(cd "$(dirname "$on_path")" && pwd -P)" != "$(cd "$INSTALL_DIR" && pwd -P)" ]; then
        warn "Another ${INSTALL_NAME} comes first in PATH: ${on_path}. Run ${installed}, or put ${INSTALL_DIR} before it in PATH"
    else
        info ""
        info "Get started by running: ${INSTALL_NAME} --help"
    fi
}

# PQVOLT_INSTALL_SOURCED=1 lets scripts/test-install.sh source the functions.
if [ "${PQVOLT_INSTALL_SOURCED:-}" != "1" ]; then
    main
fi
