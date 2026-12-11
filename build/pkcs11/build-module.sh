#!/usr/bin/env bash
#
# Build a self-contained wolfPKCS11 PKCS#11 module (wolfSSL + wolfTPM statically
# linked in) for nvolt's TPM-backed key source. The output is a single shared
# library with no wolf* runtime dependencies — only libc — suitable for
# embedding into the nvolt binary (see build/pkcs11/README.md) or shipping as a
# standalone module.
#
# Usage:
#   build/pkcs11/build-module.sh [OUTPUT_PATH]
#
# Environment overrides:
#   TPM_INTERFACE    devtpm | winapi | swtpm   (default: devtpm on Linux, winapi on
#                    Windows/MSYS). Use swtpm for CI/testing without hardware.
#   OUTPUT_PATH      where to copy the finished module
#                    (default: internal/pkcs11/dist/module.bin — the //go:embed path)
#   JOBS             parallel make jobs (default: nproc)
#   STATIC_ARCHIVES  when set to a directory, additionally install
#                    libwolfpkcs11.a/libwolftpm.a/libwolfssl.a and their headers
#                    into <dir>/lib and <dir>/include, for cgo static linking
#                    into nvolt-tpm. The shared module is still built either way.
#
# The result is stripped and its dependencies are printed for verification.
set -euo pipefail

# --- Pinned upstream versions (bump deliberately; these are the tested set) ---
# These are the fallback defaults used if build/pkcs11/versions.env is
# missing; when present, versions.env is sourced below and its values win.
# A version bump is then a one-line change to versions.env instead of here.
# Each tag is pinned by its commit too (M2 of the rc1 review): a clone whose
# HEAD is not that commit stops the build (clone-pinned.sh).
WOLFSSL_TAG=v5.9.4-stable
WOLFSSL_COMMIT=3c5eead44904df64e6a5a1f4ebdce377d35a849a
WOLFTPM_TAG=v4.2.0
WOLFTPM_COMMIT=c3c0621333f6bf8795eace065b3903d54289adc8
WOLFPKCS11_TAG=v2.2.0-stable
WOLFPKCS11_COMMIT=dbf5bd478d08c6bb783e4b9f93820087a91b6aab

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [[ -f "$SCRIPT_DIR/versions.env" ]]; then
  # shellcheck source=build/pkcs11/versions.env
  source "$SCRIPT_DIR/versions.env"
fi
# shellcheck source=build/pkcs11/clone-pinned.sh
source "$SCRIPT_DIR/clone-pinned.sh"

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUTPUT_PATH=${1:-${OUTPUT_PATH:-"$REPO_ROOT/internal/pkcs11/dist/module.bin"}}
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 4)}

# WOLF_DEBUG=1 compiles the wolf stack with DEBUG_WOLFTPM, so wolfTPM prints every
# TPM2 command and its response code (TPM_RC) to stderr. That turns an opaque
# CKR_FUNCTION_FAILED from C_Initialize into the actual failing operation +
# code — the difference between "storage hierarchy is Windows-owned" and "NV out
# of space" and "unsupported key template". Debug builds are NOT stripped (keep
# symbols/asserts). Only wired into the dev-channel debug artifacts; normal and
# release builds leave WOLF_DEBUG unset, so WOLF_DEBUG_DEFS is empty and nothing
# changes.
WOLF_DEBUG_DEFS=""
WOLF_DEBUG_STRIP=1
# TPM_THREAD_DEFS: wolfTPM keeps its active TPM context in a thread-local
# (`static THREAD_LS_T TPM2_CTX* gActiveTPM`, src/tpm2.c) whenever it is built
# without a mutex, which is the case here (SINGLE_THREADED). A PKCS#11 call
# that lands on a different OS thread than C_Initialize then finds no active
# context: TPM2_Load fails with -173 (BAD_FUNC_ARG) and wolfPKCS11 reports
# CKR_ENCRYPTED_DATA_INVALID / CKR_FUNCTION_FAILED / CKR_DEVICE_ERROR. This was
# the intermittent "TPM flakiness" on Windows (rc2 item 16). The real fix is in
# nvolt: internal/pkcs11 runs every call into the module on one OS-thread-locked
# worker goroutine, so calls stay serialised and on one thread. Defining
# WOLFTPM_NO_ACTIVE_THREAD_LS (a wolfTPM build option since 3.9.0) makes
# gActiveTPM a plain process-wide static as a second line of defence, for any
# host that calls the module from several threads (still one at a time: the
# module is built single-threaded and has no locking of its own). Passed to
# wolfTPM (where gActiveTPM lives) and to wolfPKCS11 (which includes the wolfTPM
# headers), on both the CMake/Windows and the autotools path below.
TPM_THREAD_DEFS="-DWOLFTPM_NO_ACTIVE_THREAD_LS"
if [ "${WOLF_DEBUG:-0}" = "1" ]; then
  WOLF_DEBUG_DEFS="-DDEBUG_WOLFTPM"
  WOLF_DEBUG_STRIP=0
fi

# Token store: FILESYSTEM, not TPM-NVRAM. We keep -DWOLFPKCS11_TPM (keys are
# generated/wrapped/used inside the TPM) but deliberately do NOT define
# -DWOLFPKCS11_TPM_STORE. The NV-store path stores the token in TPM NVRAM, whose
# read/write needs a TPM hierarchy authorization that Windows owns and does not
# grant user apps — C_Initialize failed there with TPM_RC_AUTH_UNAVAILABLE on a
# TPM2_NV_Read. The filesystem store keeps only TPM-wrapped key blobs on disk
# (private keys never leave the TPM), and nvolt points WOLFPKCS11_TOKEN_PATH at
# its own config dir. (WOLFPKCS11_TPM and WOLFPKCS11_TPM_STORE are independent
# #ifdefs in wolfPKCS11, so dropping the latter does not downgrade keys to
# software.)

# PIN / token-key KDF (rc2 item 24 A): PBKDF2-HMAC-SHA256, 600000 iterations,
# salted with the per-token seed. wolfPKCS11's HashPIN (src/internal.c) derives
# BOTH the stored PIN hash and the token storage key (which encrypts software
# objects such as nvolt's AES seal key) from the PIN. Its KDF is chosen at
# compile time: WOLFPKCS11_PBKDF2 > HAVE_SCRYPT > an unsalted single SHA-256
# fallback (upstream warning F-6232). Before item 24 the Windows CMake build had
# no scrypt and so used that SHA-256 fallback; Linux used scrypt N=2^10 (light).
# Both build paths now pass wolfPKCS11's own PBKDF2 option (autotools:
# --enable-pbkdf2 --with-pbkdf2-iterations=N; CMake: -DWOLFPKCS11_PBKDF2=yes
# -DPBKDF2_ITERATIONS=N), so Windows and Linux derive identically.
# patch_require_pbkdf2 turns "the option did not reach internal.c" into a build
# failure, so the SHA-256 / scrypt derivations can never be compiled in silently.
# NOTE: stores written by older modules (rc1/p11: Windows SHA-256, Linux scrypt)
# carry no KDF marker and do not log in with this derivation; reading them for a
# one-time migration is item 24 C (patched module, marker-gated).
PBKDF2_ITERATIONS=600000

# Resolve a relative STATIC_ARCHIVES against the repo root NOW, before we cd into
# the temp build dir: the install step below runs from $WORK, so a relative path
# would otherwise land in $WORK/<path> instead of the repo checkout.
if [ -n "${STATIC_ARCHIVES:-}" ]; then
  case "$STATIC_ARCHIVES" in
    /*) ;;
    *) STATIC_ARCHIVES="$REPO_ROOT/$STATIC_ARCHIVES" ;;
  esac
fi

# --- Target selection ---------------------------------------------------------
# TARGET=<os>-<arch> cross-compiles from a Linux host; unset builds natively.
# All four TPM targets build from one Linux box given the cross toolchains:
#   linux-arm64    -> gcc-aarch64-linux-gnu
#   windows-amd64  -> mingw-w64 (x86_64-w64-mingw32)
#   windows-arm64  -> llvm-mingw (aarch64-w64-mingw32)
# Darwin is intentionally unsupported: Macs have no TPM (Secure Enclave != TPM 2.0).
TARGET=${TARGET:-}
HOST_TRIPLE=""            # autotools --host (empty = native)
DEFAULT_IFACE=""
case "$TARGET" in
  ""|linux-amd64)  DEFAULT_IFACE=devtpm ;;                                    # native
  linux-arm64)     HOST_TRIPLE=aarch64-linux-gnu;    DEFAULT_IFACE=devtpm ;;
  windows-amd64)   HOST_TRIPLE=x86_64-w64-mingw32;   DEFAULT_IFACE=winapi ;;
  windows-arm64)   HOST_TRIPLE=aarch64-w64-mingw32;  DEFAULT_IFACE=winapi ;;
  darwin-*)        echo "darwin has no TPM 2.0 (Secure Enclave != TPM); no wolf module for macOS" >&2; exit 2 ;;
  *) echo "unknown TARGET: $TARGET (want linux-amd64|linux-arm64|windows-amd64|windows-arm64)" >&2; exit 2 ;;
esac

# --- wolfTPM hardware interface ---
TPM_INTERFACE=${TPM_INTERFACE:-$DEFAULT_IFACE}
case "$TPM_INTERFACE" in
  devtpm) TPM_FLAG=--enable-devtpm ;;
  winapi) TPM_FLAG=--enable-winapi ;;
  swtpm)  TPM_FLAG=--enable-swtpm ;;
  *) echo "unknown TPM_INTERFACE: $TPM_INTERFACE (want devtpm|winapi|swtpm)" >&2; exit 2 ;;
esac

# --- Cross-compile plumbing: --host makes autotools use <triple>-gcc etc. ---
HOST_FLAG=""
if [ -n "$HOST_TRIPLE" ]; then
  HOST_FLAG="--host=$HOST_TRIPLE"
  if ! command -v "${HOST_TRIPLE}-gcc" >/dev/null 2>&1 && ! command -v "${HOST_TRIPLE}-clang" >/dev/null 2>&1; then
    echo "cross toolchain for $TARGET not found (need ${HOST_TRIPLE}-gcc)" >&2; exit 3
  fi
fi

WORK=$(mktemp -d)
PREFIX="$WORK/prefix"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$PREFIX"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"

log() { printf '\n\033[1;32m== %s ==\033[0m\n' "$1" >&2; }

# wolfPKCS11's wp11_TpmInit (src/internal.c) has an unconditional printf that
# dumps the TPM caps banner ("Mfg AMD (0), Vendor AMD, Fw 6.32 ..., FIPS ...,
# CC-EAL4 ...") on EVERY C_Initialize. Embedded in nvolt that spams the banner
# on every command that touches the TPM. Gate the printf behind the
# NVOLT_TPM_CAPS env var so it is silent by default; pqvolt sets NVOLT_TPM_CAPS=1
# when -v/--debug is on. `pkcs11 list` instead sets NVOLT_TPM_CAPS_FILE to a
# temp file: the same line is then written to that file (and not printed), and
# pqvolt shows it under the "Module: built-in TPM" heading. NVOLT_TPM_CAPS_FILE
# wins over NVOLT_TPM_CAPS. getenv/fopen are already declared here:
# wolfpkcs11/pkcs11.h (included by internal.c) pulls in <stdlib.h> unless
# WOLFPKCS11_USER_ENV/NO_ENV is set, which this build never sets, and the
# printf itself needs <stdio.h>. Called right after each wolfPKCS11 clone,
# before it is configured/built (both the Windows cmake path and the Linux
# autotools path below share $WORK/wolfPKCS11). Fails the build if the printf
# is not found (upstream changed it), rather than silently shipping the spam.
patch_tpm_caps_banner() {
  perl -0pi -e '
    s{(\bprintf\(("Mfg %s.*?cc_eal4)\);)}{{ const char* nvCapsPath = getenv("NVOLT_TPM_CAPS_FILE"); FILE* nvCapsFp = (nvCapsPath != NULL) ? fopen(nvCapsPath, "w") : NULL; if (nvCapsFp != NULL) { fprintf(nvCapsFp, $2); fclose(nvCapsFp); } else if (getenv("NVOLT_TPM_CAPS") != NULL) { $1 } }}s
      or die "patch_tpm_caps_banner: Mfg printf not found\n";
  ' "$WORK/wolfPKCS11/src/internal.c"
}

# Fail the wolfPKCS11 compile unless PBKDF2 with the expected iteration count is
# in effect where HashPIN is compiled (item 24 A). Inserted right before
# HashPIN's forward declaration in src/internal.c (after all includes, so
# internal.h's PBKDF2_ITERATIONS default is visible). Fails the build if the
# anchor is not found (upstream changed it).
patch_require_pbkdf2() {
  NVOLT_PBKDF2_ITER="$PBKDF2_ITERATIONS" perl -0pi -e '
    my $n = $ENV{NVOLT_PBKDF2_ITER};
    s{(/\* Forward declaration for HashPIN)}{#if !defined(WOLFPKCS11_PBKDF2) || (PBKDF2_ITERATIONS != $n)\n#error "nvolt: wolfPKCS11 must be built with WOLFPKCS11_PBKDF2 and PBKDF2_ITERATIONS=$n (item 24 A)"\n#endif\n$1}
      or die "patch_require_pbkdf2: HashPIN forward declaration not found\n";
  ' "$WORK/wolfPKCS11/src/internal.c"
}

# TPM-sealed token key (rc2 item 24 B), flag WOLFPKCS11_TPM_SEALED_KEY. The
# token storage key becomes 32 random bytes sealed by the TPM under the user
# PIN (TPM-enforced PIN check with dictionary-attack lockout); the SO PIN is
# sealed the same way. The helper code lives in patches/tpm-sealed-key.c (read
# its header); the hooks below are small and each fails the build if its
# anchor moved upstream. Legacy (unmarked) stores keep a minimal read-only
# check so they can be migrated with C_SetPIN; see the helper file. The flag
# is passed on both build paths together with WP11_MIN_PIN_LEN=0, so a
# pin_mode none token is initialized with an EMPTY user PIN (empty authValue:
# still bound to this TPM).
SEALED_DEFS="-DWOLFPKCS11_TPM_SEALED_KEY -DWP11_MIN_PIN_LEN=0"
patch_tpm_sealed_key() {
  local p="$WORK/wolfPKCS11"
  perl -0pi -e '
    s^(#define WOLFPKCS11_STORE_XMSSKEY_PUB\s+0x13\n)^$1#define WOLFPKCS11_STORE_SEALKEY       0x14 /* nvolt: TPM-sealed token key */\n^
      or die "patch_tpm_sealed_key: store.h anchor\n";
  ' "$p/wolfpkcs11/store.h"
  perl -0pi -e '
    s^(#define WP11_TOKEN_FLAG_SO_PIN_SET\s+0x00000002\n)^$1/* nvolt TPM-sealed token key: which scheme each PIN uses (correctness only,\n * not an anti-rollback boundary) */\n#define WP11_TOKEN_FLAG_USER_SEALED    0x00000004\n#define WP11_TOKEN_FLAG_USER_PIN_EMPTY 0x00000008\n#define WP11_TOKEN_FLAG_SO_SEALED      0x00000010\n^
      or die "patch_tpm_sealed_key: internal.h flags anchor\n";
    s^(#define WP11_CTR_OVERFLOW_E\s+-14\n)^$1#define WP11_PIN_LOCKED_E              -15\n^
      or die "patch_tpm_sealed_key: internal.h error anchor\n";
    s^(WP11_LOCAL int WP11_Library_Init\(void\);\n)^#ifdef WOLFPKCS11_TPM_SEALED_KEY\nWP11_LOCAL CK_FLAGS WP11_Slot_SealedPinFlags(WP11_Slot* slot);\n#endif\n$1^
      or die "patch_tpm_sealed_key: internal.h decl anchor\n";
  ' "$p/wolfpkcs11/internal.h"
  perl -0pi -e '
    s^(    WP11_BlankPad\(pInfo->model, sizeof\(pInfo->model\)\);\n)^#ifdef WOLFPKCS11_TPM_SEALED_KEY\n    XMEMSET(pInfo->model, 0, sizeof(pInfo->model));\n    XMEMCPY(pInfo->model, "wolfpkcs11-seal", 15);\n#endif\n$1^
      or die "patch_tpm_sealed_key: slot.c model anchor\n";
    s^(    if \(WP11_Slot_IsTokenUserPinInitialized\(slot\)\)\n        pInfo->flags \|= CKF_USER_PIN_INITIALIZED;\n)^$1#ifdef WOLFPKCS11_TPM_SEALED_KEY\n    pInfo->flags |= WP11_Slot_SealedPinFlags(slot);\n#endif\n^
      or die "patch_tpm_sealed_key: slot.c token flags anchor\n";
    s^(        /\* No better error matches for pin too short for PBKDF2 HMAC \*/\n)^        case WP11_PIN_LOCKED_E:\n            rv = CKR_PIN_LOCKED;\n            break;\n$1^
      or die "patch_tpm_sealed_key: slot.c C_Login anchor\n";
    s^(        if \(ret == PIN_INVALID_E\) \{\n            rv = CKR_PIN_INCORRECT;\n            WOLFPKCS11_LEAVE\("C_SetPIN", rv\);\n            return rv;\n        \}\n)^        if (ret == WP11_PIN_LOCKED_E) {\n            rv = CKR_PIN_LOCKED;\n            WOLFPKCS11_LEAVE("C_SetPIN", rv);\n            return rv;\n        }\n$1^
      or die "patch_tpm_sealed_key: slot.c C_SetPIN anchor\n";
  ' "$p/src/slot.c"
  NVOLT_SEALED_SRC="$SCRIPT_DIR/patches/tpm-sealed-key.c" perl -0pi -e '
    my $src = do { local $/; open(my $f, "<", $ENV{NVOLT_SEALED_SRC}) or die "patch_tpm_sealed_key: $ENV{NVOLT_SEALED_SRC}: $!\n"; <$f> };
    my $S = "#ifdef WOLFPKCS11_TPM_SEALED_KEY\n";
    # store record name
    s^(        case WOLFPKCS11_STORE_DATA:\n            ret = XSNPRINTF\(name, nameLen, "%s/wp11_data_)^${S}        case WOLFPKCS11_STORE_SEALKEY:\n            ret = XSNPRINTF(name, nameLen, "%s/wp11_sealkey_%016lx_%016lx",\n                    str, id1, id2);\n            break;\n#endif\n$1^
      or die "patch_tpm_sealed_key: store name anchor\n";
    # token struct: the sealed blobs (0 user, 1 SO)
    s^(    int nextObjId;                     /\* Id for the next token object        \*/\n)^$1${S}    WOLFTPM2_KEYBLOB seal[2];          /* nvolt: sealed token key / SO secret */\n#endif\n^
      or die "patch_tpm_sealed_key: token struct anchor\n";
    # helper code, after the HashPIN forward declaration
    s^(static int HashPIN\(char\* pin, int pinLen, byte\* seed, int seedLen, byte\* hash,\n                   int hashLen, WP11_Slot\* slot\);\n)^$1\n$src\n^
      or die "patch_tpm_sealed_key: helper anchor\n";
    # C_Initialize: empty PIN from the flag, never a TPM probe
    s^(static int wp11_Token_HasEmptyPin\(WP11_Slot\* slot, WP11_Token\* token\)\n\{\n    int ret = 0;\n    byte hash\[PIN_HASH_SZ\];\n\n)^$1${S}    /* Answered from the flags: a "" probe of a sealed key would be a failed\n     * TPM authorization. A legacy store never has an empty PIN (the minimum\n     * PIN length was 4). */\n    (void)slot;\n    (void)hash;\n    if ((token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) != 0) {\n        ret = (token->tokenFlags & WP11_TOKEN_FLAG_USER_SEALED) != 0 &&\n              (token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_EMPTY) != 0;\n        token->userPinEmpty = ret ? 1 : 2;\n    }\n    return ret;\n#endif\n^
      or die "patch_tpm_sealed_key: HasEmptyPin anchor\n";
    # token load: read the sealed blobs with the token record
    s^(        wp11_storage_close\(storage\);\n\n        object = token->object;\n        for \(i = token->objCnt - 1; \(ret == 0\) && \(i >= 0\); i--\) \{\n            /\* Load the objects\. \*/\n)^        wp11_storage_close(storage);\n${S}        if (ret == 0)\n            ret = wp11_Sealed_LoadBlobs(token, tokenId);\n#endif\n\n        object = token->object;\n        for (i = token->objCnt - 1; (ret == 0) && (i >= 0); i--) {\n            /* Load the objects. */\n^
      or die "patch_tpm_sealed_key: token load anchor\n";
    # token load: empty PIN decodes with the unsealed key
    s^(            ret = HashPIN\(\(char\*\)"", 0, token->seed, sizeof\(token->seed\),\n                          token->key, sizeof\(token->key\), slot\);\n)^${S}            ret = wp11_Tpm_Unseal(slot, &token->seal[WP11_SEAL_USER], "", 0,\n                                  token->key, sizeof(token->key));\n#else\n$1#endif\n^
      or die "patch_tpm_sealed_key: empty decode anchor\n";
    # token store pass: write the sealed blobs in the same pass
    s^(        ret = wp11_storage_close_write\(storage, ret\);\n    \}\n)(\n    return ret;\n\}\n\n/\*\*\n \* Store records of the token as one pass)^$1${S}    if (ret == 0)\n        ret = wp11_Sealed_StoreBlobs(token, tokenId);\n#endif\n$2^
      or die "patch_tpm_sealed_key: store pass anchor\n";
    # SO / user PIN checks and SO PIN set: sealed replacements
    s^(int WP11_Slot_CheckSOPin\(WP11_Slot\* slot, char\* pin, int pinLen\)\n\{\n    int ret = 0;\n    WP11_Token\* token;\n    byte hash\[PIN_HASH_SZ\];\n\n)^$1${S}    (void)ret;\n    (void)token;\n    (void)hash;\n    return wp11_Sealed_CheckSOPin(slot, pin, pinLen);\n#else\n^
      or die "patch_tpm_sealed_key: CheckSOPin anchor\n";
    s^(    wc_ForceZero\(hash, sizeof\(hash\)\);\n\n    return ret;\n\}\n\n/\*\*\n \* Check the SO PIN with the failed-login lockout applied)^    wc_ForceZero(hash, sizeof(hash));\n\n    return ret;\n#endif\n}\n\n/**\n * Check the SO PIN with the failed-login lockout applied^
      or die "patch_tpm_sealed_key: CheckSOPin end anchor\n";
    s^(int WP11_Slot_CheckUserPin\(WP11_Slot\* slot, char\* pin, int pinLen\)\n\{\n    int ret = 0;\n    WP11_Token\* token;\n    byte hash\[PIN_HASH_SZ\];\n    byte seed\[PIN_SEED_SZ\];\n\n)^$1${S}    (void)ret;\n    (void)token;\n    (void)hash;\n    (void)seed;\n    return wp11_Sealed_CheckUserPin(slot, pin, pinLen);\n#else\n^
      or die "patch_tpm_sealed_key: CheckUserPin anchor\n";
    s^(    wc_ForceZero\(hash, sizeof\(hash\)\);\n\n    return ret;\n\}\n)(\n/\*\*\n \* Log the SO \(Security Officer\) into the token\.)^    wc_ForceZero(hash, sizeof(hash));\n\n    return ret;\n#endif\n}\n$2^
      or die "patch_tpm_sealed_key: CheckUserPin end anchor\n";
    s^(int WP11_Slot_SetSOPin\(WP11_Slot\* slot, char\* pin, int pinLen\)\n)\{\n^$1${S}{\n    return wp11_Sealed_SetSOPin(slot, pin, pinLen);\n}\n#else\n{\n^
      or die "patch_tpm_sealed_key: SetSOPin anchor\n";
    s^(    wc_ForceZero\(oldPinSeed, sizeof\(oldPinSeed\)\);\n#endif\n\n    return ret;\n\}\n)^$1#endif /* WOLFPKCS11_TPM_SEALED_KEY */\n^
      or die "patch_tpm_sealed_key: SetSOPin end anchor\n";
    # C_Login: unseal (sealed) or the legacy check
    s^(    ret = HashPIN\(pin, pinLen, d->userPinSeed, sizeof\(d->userPinSeed\), d->hash,\n.*?sizeof\(d->key\), slot\);\n    \}\n#endif\n)^${S}    ret = wp11_Sealed_UserPinToKey(slot, pin, pinLen, d->userPinSeed,\n        d->userPin, userPinLen, d->seed, d->key);\n#else\n$1#endif\n^s
      or die "patch_tpm_sealed_key: UserLogin anchor\n";
    # C_InitPIN / C_SetPIN: old PIN by unseal or legacy check, new random key sealed
    s^(    byte oldKey\[AES_256_KEY_SIZE\];     /\* Token key derived from old PIN      \*/\n#endif\n)^$1${S}    WOLFTPM2_KEYBLOB sealBlob;         /* nvolt: new sealed token key         */\n#endif\n^
      or die "patch_tpm_sealed_key: SetUserPinData anchor\n";
    s^(    byte key\[AES_256_KEY_SIZE\];\n#endif\n\} WP11_UserPinState;)^    byte key[AES_256_KEY_SIZE];\n#endif\n${S}    WOLFTPM2_KEYBLOB seal;\n#endif\n} WP11_UserPinState;^
      or die "patch_tpm_sealed_key: UserPinState anchor\n";
    s^(    XMEMCPY\(state->key, token->key, sizeof\(state->key\)\);\n)^$1${S}    XMEMCPY(&state->seal, &token->seal[WP11_SEAL_USER], sizeof(state->seal));\n#endif\n^
      or die "patch_tpm_sealed_key: SaveUserPinState anchor\n";
    s^(    XMEMCPY\(token->key, state->key, sizeof\(token->key\)\);\n)^$1${S}    XMEMCPY(&token->seal[WP11_SEAL_USER], &state->seal, sizeof(state->seal));\n#endif\n^
      or die "patch_tpm_sealed_key: RestoreUserPinState anchor\n";
    s^(    /\* Costly Operations done out of lock\. \*/\n    if \(ret == 0 && oldPin != NULL\) \{\n        ret = HashPIN\(oldPin, oldPinLen, d->prev\.userPinSeed,.*?d->oldKey, sizeof\(d->oldKey\), slot\);\n    \}\n#endif\n)^${S}    if (ret == 0 && oldPin != NULL) {\n        ret = wp11_Sealed_UserPinToKey(slot, oldPin, oldPinLen,\n            d->prev.userPinSeed, d->prev.userPin, d->prev.userPinLen,\n            d->prev.seed, d->oldKey);\n    #ifndef WOLFPKCS11_NO_TIME\n        oldPinRet = ret;\n    #endif\n    }\n    if (ret == 0) {\n        ret = wp11_Sealed_NewUserKey(slot, pin, pinLen, d->userPin, d->key,\n                                     &d->sealBlob);\n    }\n#else\n$1#endif\n^s
      or die "patch_tpm_sealed_key: SetUserPin anchor\n";
    s^(        token->tokenFlags \|= WP11_TOKEN_FLAG_USER_PIN_SET;\n)(    #ifndef WOLFPKCS11_NO_STORE\n        XMEMCPY\(token->seed, d->seed, sizeof\(token->seed\)\);\n)^$1${S}        XMEMCPY(&token->seal[WP11_SEAL_USER], &d->sealBlob,\n                sizeof(d->sealBlob));\n        token->tokenFlags |= WP11_TOKEN_FLAG_USER_SEALED;\n        if (pinLen == 0) {\n            token->tokenFlags |= WP11_TOKEN_FLAG_USER_PIN_EMPTY;\n            token->userPinEmpty = 1;\n        }\n        else {\n            token->tokenFlags &= ~WP11_TOKEN_FLAG_USER_PIN_EMPTY;\n            token->userPinEmpty = 2;\n        }\n#endif\n$2^
      or die "patch_tpm_sealed_key: SetUserPin commit anchor\n";
  ' "$p/src/internal.c"
}

# wolfTPM 4.2 computes the command HMAC of every session from its own nonces
# only. TPM 2.0 Part 1 ("HMAC Computation") also puts into the HMAC of the
# FIRST session, when it authorizes a handle, the nonceTPM of a later decrypt
# session and of a later, different encrypt session (ComputeCommandHMAC in the
# TCG reference code). Without that a command authorized by an HMAC/policy
# session at index 0 with parameter encryption on a separate session at index
# 1 fails with TPM_RC_AUTH_FAIL. patches/tpm-sealed-key.c needs exactly that
# shape for TPM2_Unseal (policy session authorizes, a non-authorizing HMAC
# session encrypts the unsealed token key; see wp11_Tpm_Unseal for why: the
# rc2 blocker "Linux TPM sealer across processes"). Only commands with a
# second decrypt/encrypt session change; every other HMAC is byte-identical.
# The extra nonces are appended to nonceOlder, which TPM2_CalcHmac hashes
# right before sessionAttributes, i.e. exactly where the spec puts them.
# Fails the build if the anchor moved upstream.
patch_wolftpm_hmac_nonces() {
  perl -0pi -e '
    s^(            /\* this is done after encryption \*/\n)            rc = TPM2_CalcHmac\(session->authHash, &session->auth, &hash,\n                &session->nonceCaller, &session->nonceTPM,\n                authCmd.sessionAttributes, &authCmd.hmac\);\n^$1            {
                /* nvolt patch: nonceTPMdecrypt / nonceTPMencrypt of later
                 * sessions in the HMAC of an authorizing first session. */
                struct { UINT16 size; BYTE buffer[3 * sizeof(TPMU_HA)]; } nvOld;
                int nvDec = -1, nvEnc = -1, nvJ;
                nvOld.size = session->nonceTPM.size;
                if (nvOld.size > sizeof(TPMU_HA))
                    nvOld.size = sizeof(TPMU_HA);
                XMEMCPY(nvOld.buffer, session->nonceTPM.buffer, nvOld.size);
                if (i == 0 && (info->flags & (CMD_FLAG_AUTH_USER1 |
                        CMD_FLAG_AUTH_ADMIN | CMD_FLAG_AUTH_DUP)) != 0) {
                    for (nvJ = 1; nvJ < info->authCnt; nvJ++) {
                        TPM2_AUTH_SESSION* nvS = &ctx->session[nvJ];
                        TPMA_SESSION nvA = nvS->sessionAttributes;
                        if (nvS->sessionHandle == TPM_RS_PW)
                            continue;
                        if ((info->flags & (CMD_FLAG_ENC2 | CMD_FLAG_ENC4)) == 0)
                            nvA &= ~TPMA_SESSION_decrypt;
                        if ((info->flags & (CMD_FLAG_DEC2 | CMD_FLAG_DEC4)) == 0)
                            nvA &= ~TPMA_SESSION_encrypt;
                        if (nvDec < 0 && (nvA & TPMA_SESSION_decrypt))
                            nvDec = nvJ;
                        if (nvEnc < 0 && (nvA & TPMA_SESSION_encrypt))
                            nvEnc = nvJ;
                    }
                    if (nvEnc == nvDec)
                        nvEnc = -1;
                    for (nvJ = 0; nvJ < 2; nvJ++) {
                        int nvIdx = (nvJ == 0) ? nvDec : nvEnc;
                        UINT16 nvSz;
                        if (nvIdx < 0)
                            continue;
                        nvSz = ctx->session[nvIdx].nonceTPM.size;
                        if (nvSz > sizeof(TPMU_HA))
                            nvSz = sizeof(TPMU_HA);
                        XMEMCPY(&nvOld.buffer[nvOld.size],
                            ctx->session[nvIdx].nonceTPM.buffer, nvSz);
                        nvOld.size += nvSz;
                    }
                }
                rc = TPM2_CalcHmac(session->authHash, &session->auth, &hash,
                    &session->nonceCaller, (const TPM2B_NONCE*)&nvOld,
                    authCmd.sessionAttributes, &authCmd.hmac);
            }
^ or die "patch_wolftpm_hmac_nonces: command HMAC anchor not found\n";
  ' "$WORK/wolfTPM/src/tpm2.c"
}

# =============================================================================
# Windows targets: CMake cross-build (separate from the autotools path below).
# -----------------------------------------------------------------------------
# autotools+libtool cannot emit a self-contained DLL from the static wolf .a
# archives under mingw: libtool rewrites the link, drops -ldl and mishandles
# -no-undefined, so the shared-object link never succeeds (this is what failed
# for the windows targets, NOT mingw itself). CMake invokes `<triple>-gcc
# -shared` directly, bypassing libtool, and produces a wolfPKCS11.dll whose only
# runtime dependencies are Windows system DLLs — wolfSSL + wolfTPM are baked in
# as static archives, and the TPM backend talks to TBS (TPM Base Services), the
# native Windows TPM 2.0 API, so no wolf* or libgcc runtime DLL is needed.
#
# The Linux/musl autotools path below is untouched and still serves every
# linux-* target and the STATIC_ARCHIVES (nvolt-tpm-static) build.
# =============================================================================
if [[ "$TARGET" == windows-* ]]; then
  command -v cmake >/dev/null || { echo "cmake required for windows targets (>=3.24; older cmake leaks generator-expressions from the wolf imported configs)" >&2; exit 3; }
  command -v ninja >/dev/null || { echo "ninja required for windows targets" >&2; exit 3; }

  case "$TARGET" in
    windows-amd64) TRIPLE=x86_64-w64-mingw32;  SYSPROC=x86_64  ;;
    windows-arm64) TRIPLE=aarch64-w64-mingw32; SYSPROC=aarch64 ;;
  esac
  # Windows 10 API level. mingw's <tbs.h> only declares TBS_HCONTEXT (the handle
  # wolfTPM's WINAPI/TBS backend stores) when _WIN32_WINNT >= 0x0600; without it
  # the handle degrades to int and tpm2_winapi.c fails to compile (assigning NULL
  # to an int, which wolfTPM's -Werror makes fatal).
  WINNT=0x0A00

  TC="$WORK/toolchain-$TARGET.cmake"
  cat > "$TC" <<EOF
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR $SYSPROC)
set(CMAKE_C_COMPILER  $TRIPLE-gcc)
set(CMAKE_RC_COMPILER $TRIPLE-windres)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
EOF

  cmake_build() { # <src-dir> <extra cmake args...>
    local src=$1; shift
    cmake -S "$src" -B "$src/build" -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE="$TC" \
      -DCMAKE_PREFIX_PATH="$PREFIX" -DCMAKE_INSTALL_PREFIX="$PREFIX" \
      -DCMAKE_BUILD_TYPE=Release "$@" >&2
    cmake --build "$src/build" --parallel "$JOBS" >&2
  }

  log "wolfSSL $WOLFSSL_TAG (static, cmake cross -> $TRIPLE)"
  clone_pinned wolfSSL https://github.com/wolfSSL/wolfssl.git "$WOLFSSL_TAG" "$WOLFSSL_COMMIT" "$WORK/wolfssl"
  # -DHAVE_GETPID=OFF pre-seeds the cache entry that wolfSSL >= 5.9.4's
  # check_symbol_exists(getpid "unistd.h") would set (mingw's unistd.h declares
  # it). With it ON, options.h gets HAVE_GETPID and random.c calls getpid() for
  # its fork check, but a SINGLE_THREADED Windows build never includes
  # <process.h>/<unistd.h> there: llvm-mingw (windows-arm64) fails with
  # "call to undeclared function 'getpid'" (random.c:2961/3570); gcc < 14
  # (windows-amd64) only warns. OFF goes into options.h, so wolfTPM/wolfPKCS11
  # see the same WC_RNG layout (no pid field), exactly as with 5.9.2, which
  # never exported HAVE_GETPID. Windows has no fork(), so nothing is lost.
  cmake_build "$WORK/wolfssl" -DBUILD_SHARED_LIBS=OFF -DHAVE_GETPID=OFF \
    -DWOLFSSL_EXAMPLES=no -DWOLFSSL_CRYPT_TESTS=no -DWOLFSSL_SINGLE_THREADED=yes \
    -DWOLFSSL_AESCFB=yes -DWOLFSSL_KEYGEN=yes -DWOLFSSL_PWDBASED=yes \
    -DWOLFSSL_CRYPTOCB=yes -DWOLFSSL_PUBLIC_MP=yes -DWOLFSSL_WC_RSA_DIRECT=yes \
    -DWOLFSSL_AESKEYWRAP=yes -DWOLFSSL_RSA_PSS=yes \
    -DCMAKE_C_FLAGS="-DHAVE_AES_ECB -DWOLFSSL_PUBLIC_MP -DHAVE_SCRYPT"
  cmake --install "$WORK/wolfssl/build" >&2

  log "wolfTPM $WOLFTPM_TAG (static, WINAPI/TBS interface)"
  clone_pinned wolfTPM https://github.com/wolfSSL/wolfTPM.git "$WOLFTPM_TAG" "$WOLFTPM_COMMIT" "$WORK/wolfTPM"
  patch_wolftpm_hmac_nonces   # spec HMAC with a separate encrypt session (rc2 sealer blocker)
  cmake_build "$WORK/wolfTPM" -DBUILD_SHARED_LIBS=OFF \
    -DWOLFTPM_EXAMPLES=OFF -DWOLFTPM_INTERFACE=WINAPI -DWOLFTPM_SINGLE_THREADED=yes \
    -DWOLFTPM_NO_ACTIVE_THREAD_LS=yes \
    -DCMAKE_C_FLAGS="-D_WIN32_WINNT=$WINNT $TPM_THREAD_DEFS $WOLF_DEBUG_DEFS"
  cmake --install "$WORK/wolfTPM/build" >&2
  # wolfTPM's cmake install omits the example HAL header that wolfPKCS11's TPM
  # path #includes as <hal/tpm_io.h> (autotools installs it; cmake does not).
  # tpm_io.c itself is already compiled into libwolftpm.a, so staging the header
  # is enough. Mirrors the autotools layout ($PREFIX/include/hal/).
  mkdir -p "$PREFIX/include/hal"
  cp "$WORK/wolfTPM/hal/"*.h "$PREFIX/include/hal/"

  log "wolfPKCS11 $WOLFPKCS11_TAG (shared DLL; wolfSSL+wolfTPM baked in, TBS-backed)"
  clone_pinned wolfPKCS11 https://github.com/wolfSSL/wolfPKCS11.git "$WOLFPKCS11_TAG" "$WOLFPKCS11_COMMIT" "$WORK/wolfPKCS11"
  patch_tpm_caps_banner   # gate the TPM caps-banner printf behind NVOLT_TPM_CAPS
  patch_require_pbkdf2    # build fails unless PBKDF2 (item 24 A) reaches HashPIN
  patch_tpm_sealed_key    # TPM-sealed token key (item 24 B), enabled by SEALED_DEFS
  # Notes on the link flags:
  #  -ltbs (via CMAKE_C_STANDARD_LIBRARIES, so it lands LAST on the link line,
  #    after -lwolftpm): wolfPKCS11 links wolfTPM as a raw -lwolftpm rather than
  #    the wolftpm::wolftpm imported target, so it does not inherit wolfTPM's
  #    declared TBS dependency; add it explicitly or Tbsi_*/Tbsip_* stay undefined.
  #  -static-libgcc: drop the libgcc_s_seh-1.dll runtime dependency so the module
  #    loads on a stock Windows box with no mingw runtime present.
  #  -DWP11_DLL: wolfPKCS11's visibility.h leaves WP11_API empty on mingw unless
  #    WP11_DLL is defined; without it the C_* PKCS#11 entry points are never
  #    marked __declspec(dllexport) and C_GetFunctionList is not exported, so the
  #    module has no usable PKCS#11 interface. (Some wolfSSL/wolfTPM internal
  #    symbols also land in the export table via mingw ld's default auto-export;
  #    harmless bloat — nvolt resolves only C_GetFunctionList by name.)
  cmake -S "$WORK/wolfPKCS11" -B "$WORK/wolfPKCS11/build" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$TC" \
    -DCMAKE_PREFIX_PATH="$PREFIX" -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DWOLFPKCS11_TPM=yes -DWOLFPKCS11_SINGLE_THREADED=yes \
    -DWOLFPKCS11_PBKDF2=yes -DPBKDF2_ITERATIONS="$PBKDF2_ITERATIONS" \
    -DCMAKE_C_FLAGS="-D_WIN32_WINNT=$WINNT -DWP11_DLL $TPM_THREAD_DEFS $SEALED_DEFS $WOLF_DEBUG_DEFS" \
    -DCMAKE_SHARED_LINKER_FLAGS="-L$PREFIX/lib -static-libgcc" \
    -DCMAKE_C_STANDARD_LIBRARIES="-ltbs" >&2
  # Build only the library target: wolfPKCS11's examples #include <dlfcn.h>
  # (absent on Windows) and would fail the default `all` build.
  cmake --build "$WORK/wolfPKCS11/build" --target wolfpkcs11 --parallel "$JOBS" >&2

  # No `| head` here: under `pipefail`, head closing the pipe early would SIGPIPE
  # find and fail the assignment. -name '*.dll' excludes the *.dll.a import lib,
  # and the shared lib lands directly in build/, so this matches exactly one file.
  DLL=$(find "$WORK/wolfPKCS11/build" -maxdepth 1 -name 'libwolfpkcs11*.dll' -type f)
  [ -n "$DLL" ] || { echo "cmake build produced no wolfPKCS11 DLL" >&2; exit 1; }
  mkdir -p "$(dirname "$OUTPUT_PATH")"
  cp "$DLL" "$OUTPUT_PATH"
  [ "$WOLF_DEBUG_STRIP" = "1" ] && { "$TRIPLE-strip" --strip-unneeded "$OUTPUT_PATH" 2>/dev/null || true; }

  log "RESULT"
  echo "target:  $TARGET (cmake cross via $TRIPLE)" >&2
  echo "module:  $OUTPUT_PATH" >&2
  echo "size:    $(ls -lh "$OUTPUT_PATH" | awk '{print $5}')" >&2
  # Verify the PE export directory (survives strip, unlike the nm symbol table).
  # C_GetFunctionList is the single entry point nvolt resolves; assert on it.
  # NB1: read the WHOLE `objdump -p` dump, not a section slice — GNU binutils
  #   objdump (amd64/mingw) and LLVM objdump (arm64/llvm-mingw) format the export
  #   table completely differently, but both print the literal export names, so a
  #   substring match is toolchain-agnostic.
  # NB2: capture once and match with a bash `case` — piping objdump into `grep
  #   -q` would SIGPIPE objdump and, under `pipefail`, report a false failure on a
  #   *successful* match.
  EXPORTS=$("$TRIPLE-objdump" -p "$OUTPUT_PATH" 2>/dev/null)
  C_EXPORTS=$(printf '%s\n' "$EXPORTS" | grep -oE '\bC_[A-Za-z0-9_]+' | sort -u | wc -l)
  echo "exports: $C_EXPORTS PKCS#11 C_ functions" >&2
  case "$EXPORTS" in
    *C_GetFunctionList*) ;;
    *) echo "ERROR: module does not export C_GetFunctionList" >&2; exit 1 ;;
  esac
  echo "DLL deps (want system DLLs only; no libwolf*/libgcc):" >&2
  "$TRIPLE-objdump" -p "$OUTPUT_PATH" 2>/dev/null | awk '/DLL Name/{print "  "$3}' | sort -u >&2 || true
  exit 0
fi

log "wolfSSL $WOLFSSL_TAG (single-threaded static; --enable-singlethreaded keeps the static link tests free of pthread symbols)"
clone_pinned wolfSSL https://github.com/wolfSSL/wolfssl.git "$WOLFSSL_TAG" "$WOLFSSL_COMMIT" "$WORK/wolfssl"
cd "$WORK/wolfssl"
./autogen.sh
# wolfSSL portability fixes for the hardest cross / musl targets. These go on
# `make`, NOT `./configure`: configure's CFLAGS are also used for autoconf's
# feature tests, and -Wno-implicit-function-declaration there makes the compiler
# stop reporting undeclared functions, which aborts configure ("cannot make
# <cc> report undeclared builtins"). At make time the flags only affect the
# library build, and automake composes "$(AM_CFLAGS) $(CFLAGS)" so a `make
# CFLAGS=` lands after wolfSSL's own -Werror and wins.
#  - Windows (mingw gcc, llvm-mingw clang): random.c calls getpid() without a
#    header include -> implicit-decl / nested-extern errors. -include unistd.h
#    supplies the declaration (resolved from each compiler's OWN sysroot, so safe
#    on mingw/musl/glibc), so getpid emits no warning at all.
#  - Native musl aarch64: cpuid.c includes <asm/hwcap.h>, which musl-gcc doesn't
#    expose. For NATIVE builds only (empty --host) add the host kernel headers as
#    an idirafter fallback (musl's own headers still win); never for cross
#    builds, where host /usr/include is the wrong arch.
# NOTE: `make CFLAGS=` REPLACES the CFLAGS wolfSSL baked at configure time (which
# included -fPIC and the feature -D defines), so this must carry them itself —
# otherwise wolfSSL objects come out non-PIC and wolfPKCS11's shared-object link
# fails with "relocation ... can not be used when making a shared object".
WOLF_CFLAGS="-g -O2 -fPIC -include unistd.h -Wno-error -Wno-implicit-function-declaration -Wno-nested-externs -Wno-missing-format-attribute -DWOLFSSL_PUBLIC_MP -DWC_RSA_DIRECT -DHAVE_AES_ECB -DHAVE_AES_KEYWRAP"
if [ -z "$HOST_TRIPLE" ]; then
  MULTIARCH=$(gcc -print-multiarch 2>/dev/null || true)
  WOLF_CFLAGS="$WOLF_CFLAGS -idirafter /usr/include${MULTIARCH:+ -idirafter /usr/include/$MULTIARCH}"
fi
# configure stays clean so autoconf's function/decl detection works.
./configure $HOST_FLAG --prefix="$PREFIX" --enable-static --disable-shared --enable-singlethreaded \
  --disable-examples --disable-crypttests \
  --enable-aescfb --enable-rsapss --enable-keygen --enable-pwdbased \
  --enable-scrypt --enable-cryptocb \
  C_EXTRA_FLAGS="-fPIC -DWOLFSSL_PUBLIC_MP -DWC_RSA_DIRECT -DHAVE_AES_ECB -DHAVE_AES_KEYWRAP"
make -j"$JOBS" CFLAGS="$WOLF_CFLAGS"
make install

log "wolfTPM $WOLFTPM_TAG (interface: $TPM_INTERFACE)"
clone_pinned wolfTPM https://github.com/wolfSSL/wolfTPM.git "$WOLFTPM_TAG" "$WOLFTPM_COMMIT" "$WORK/wolfTPM"
patch_wolftpm_hmac_nonces   # spec HMAC with a separate encrypt session (rc2 sealer blocker)
cd "$WORK/wolfTPM"
./autogen.sh
./configure $HOST_FLAG --prefix="$PREFIX" --enable-static --disable-shared "$TPM_FLAG" \
  --disable-examples --with-wolfcrypt="$PREFIX" CFLAGS="-fPIC $TPM_THREAD_DEFS $WOLF_DEBUG_DEFS"
make -j"$JOBS"
make install

log "wolfPKCS11 $WOLFPKCS11_TAG (shared module; wolfSSL+wolfTPM baked in as static archives)"
clone_pinned wolfPKCS11 https://github.com/wolfSSL/wolfPKCS11.git "$WOLFPKCS11_TAG" "$WOLFPKCS11_COMMIT" "$WORK/wolfPKCS11"
patch_tpm_caps_banner   # gate the TPM caps-banner printf behind NVOLT_TPM_CAPS
patch_require_pbkdf2    # build fails unless PBKDF2 (item 24 A) reaches HashPIN
patch_tpm_sealed_key    # TPM-sealed token key (item 24 B), enabled by SEALED_DEFS
cd "$WORK/wolfPKCS11"
./autogen.sh
./configure $HOST_FLAG --prefix="$PREFIX" --enable-static --enable-singlethreaded --enable-wolftpm --disable-dh \
  --enable-pbkdf2 --with-pbkdf2-iterations="$PBKDF2_ITERATIONS" \
  --disable-examples --with-wolfcrypt="$PREFIX" \
  CPPFLAGS="-I$PREFIX/include $TPM_THREAD_DEFS $SEALED_DEFS" CFLAGS="-I$PREFIX/include $TPM_THREAD_DEFS $SEALED_DEFS $WOLF_DEBUG_DEFS" \
  LDFLAGS="-L$PREFIX/lib"
# On Windows, wolfPKCS11's examples #include <dlfcn.h> (Unix dlopen, absent on
# mingw), and --disable-examples doesn't stop `make all` building them — so build
# only the library (the module we embed). Its sources also use
# __attribute__((visibility)), unsupported on mingw (Windows uses dllexport),
# which wolfPKCS11's own -Werror makes fatal. `make CFLAGS=` overrides configure's
# CFLAGS, so re-add its -D/-I and drop -Werror; -include unistd.h mirrors the
# wolfSSL fix. Other targets keep plain `make all` unchanged.
if [[ "$HOST_TRIPLE" == *mingw* ]]; then
  make -j"$JOBS" src/libwolfpkcs11.la \
    CFLAGS="-g -O2 -I$PREFIX/include -include unistd.h -Wno-error -Wno-attributes $TPM_THREAD_DEFS $SEALED_DEFS $WOLF_DEBUG_DEFS"
else
  make -j"$JOBS"
fi

if [ -n "${STATIC_ARCHIVES:-}" ]; then
  log "installing static archives + headers to $STATIC_ARCHIVES (cgo static-link mode)"
  # wolfPKCS11 static archive is not installed by the shared-module build; add
  # --enable-static to its configure (above) and install here.
  make -C "$WORK/wolfPKCS11" install >/dev/null   # installs libwolfpkcs11.a when --enable-static
  mkdir -p "$STATIC_ARCHIVES/lib" "$STATIC_ARCHIVES/include"
  cp "$PREFIX"/lib/libwolfpkcs11.a "$PREFIX"/lib/libwolftpm.a "$PREFIX"/lib/libwolfssl.a "$STATIC_ARCHIVES/lib/"
  cp -r "$PREFIX"/include/wolfpkcs11 "$PREFIX"/include/wolfssl "$PREFIX"/include/wolftpm "$STATIC_ARCHIVES/include/"
  echo "static archives installed to $STATIC_ARCHIVES" >&2
fi

SO=$(find "$WORK/wolfPKCS11" \( -name 'libwolfpkcs11.so*' -o -name 'libwolfpkcs11*.dll' \) -type f | head -1)
[ -n "$SO" ] || { echo "build produced no module" >&2; exit 1; }

mkdir -p "$(dirname "$OUTPUT_PATH")"
cp "$SO" "$OUTPUT_PATH"
# Use the target's strip for cross builds (native strip can't touch PE/ARM objects).
STRIP="strip"; [ -n "$HOST_TRIPLE" ] && command -v "${HOST_TRIPLE}-strip" >/dev/null && STRIP="${HOST_TRIPLE}-strip"
[ "$WOLF_DEBUG_STRIP" = "1" ] && { "$STRIP" --strip-unneeded "$OUTPUT_PATH" 2>/dev/null || true; }

log "RESULT"
echo "target:  ${TARGET:-native ($(uname -s)-$(uname -m))}" >&2
echo "module:  $OUTPUT_PATH" >&2
echo "size:    $(ls -lh "$OUTPUT_PATH" | awk '{print $5}')" >&2
echo "type:    $(file -b "$OUTPUT_PATH" 2>/dev/null | cut -c1-60)" >&2
# ldd/readelf only meaningful for a native ELF; use readelf -d for cross ELF deps.
if [ -z "$HOST_TRIPLE" ]; then
  echo "deps (want no libwolfssl/libwolftpm):" >&2
  ldd "$OUTPUT_PATH" 2>/dev/null | sed 's/^/  /' >&2 || true
else
  echo "NEEDED (want no libwolfssl/libwolftpm; system libs only):" >&2
  { "${HOST_TRIPLE}-readelf" -d "$OUTPUT_PATH" 2>/dev/null || readelf -d "$OUTPUT_PATH" 2>/dev/null; } | grep NEEDED | sed 's/^/  /' >&2 || true
fi
