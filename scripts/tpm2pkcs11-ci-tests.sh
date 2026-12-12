#!/usr/bin/env bash
# tpm2pkcs11-ci-tests.sh: rc2 item 24 G, tpm2-pkcs11 (the tpm2-software
# project's PKCS#11 module) as a tested alternative TPM module, on swtpm.
#
# Runs inside scripts/tpm2pkcs11-test.sh (Docker, Debian bookworm) or the
# tpm2-pkcs11 CI job (Ubuntu). Needs: swtpm, tpm2-abrmd, libtpm2-pkcs11-1,
# libtpm2-pkcs11-tools (tpm2_ptool), libtss2-tcti-swtpm0, libtss2-tcti-tabrmd0,
# dbus, Go.
#
# tpm2-pkcs11 talks to the TPM through the TSS; against swtpm directly its
# tpm2_ptool runs out of TPM object memory (TPM_RC_OBJECT_MEMORY), so a
# resource manager is needed: tpm2-abrmd on a private D-Bus session bus.
# Its own swtpm instance (port 2341) keeps it apart from the wolfPKCS11 tests.
#
# Then TestTPM2PKCS11CLI (internal/cli) drives the pqvolt binary against the
# module: `pkcs11 list` shows "TPM-bound, PIN checked by TPM"; an RSA key made
# with `pkcs11 generate` works for init/push/run (RSA-OAEP on the TPM); the
# token has no AES-GCM and no ECDH, so `machine upgrade` (auto sealer) takes
# the item 24 E path and the machine stays v1 with a clear message; a wrong
# PIN is refused by the TPM.
set -euo pipefail

if [ -z "${NVOLT_TPM2_IN_DBUS:-}" ]; then
	export NVOLT_TPM2_IN_DBUS=1
	exec dbus-run-session -- bash "$0" "$@"
fi

work=$(mktemp -d /tmp/t2p.XXXXXX)
mkdir -p "$work/tpm" "$work/store"
swtpm socket --tpm2 --tpmstate dir="$work/tpm" --server type=tcp,port=2341 --ctrl type=tcp,port=2342 \
	--flags not-need-init,startup-clear --log file="$work/swtpm.log" &
swtpm_pid=$!
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/2341) 2>/dev/null && break; sleep 0.1; done
tpm2-abrmd --session --allow-root --tcti=swtpm:host=127.0.0.1,port=2341 &
abrmd_pid=$!
cleanup() { kill "$abrmd_pid" "$swtpm_pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
export TPM2TOOLS_TCTI=tabrmd:bus_type=session TPM2_PKCS11_TCTI=tabrmd:bus_type=session TPM2_PKCS11_STORE="$work/store"
for _ in $(seq 1 50); do tpm2_getcap properties-fixed >/dev/null 2>&1 && break; sleep 0.2; done
# Lenient DA parameters (the wrong-PIN test must not lock the TPM for long).
tpm2_dictionarylockout -s -n 10 -t 1 -l 1 >/dev/null 2>&1 || true

tpm2_ptool init >/dev/null
tpm2_ptool addtoken --pid=1 --label=nvolt-t2 --userpin="${NVOLT_TPM2_PIN:-1234}" --sopin=so-5678 >/dev/null

# Debian bookworm and Ubuntu 24.04 install the module in the multiarch lib
# directory; Ubuntu 26.04 (ubuntu-latest since late 2026) only in its pkcs11/
# subdirectory.
mod=""
for m in /usr/lib/*/libtpm2_pkcs11.so* /usr/lib/*/pkcs11/libtpm2_pkcs11.so* /usr/lib/libtpm2_pkcs11.so*; do
	[ -f "$m" ] && { mod=$m; break; }
done
[ -n "$mod" ] || { echo "tpm2-pkcs11 module not found" >&2; exit 1; }
echo "tpm2-pkcs11: module $mod, token nvolt-t2" >&2

export NVOLT_TEST_TPM2PKCS11_MODULE="$mod" NVOLT_TEST_TPM2PKCS11_PIN="${NVOLT_TPM2_PIN:-1234}"
CGO_ENABLED=0 go test -count=1 -vet=off -tags pkcs11 -run '^TestTPM2PKCS11' -v ./internal/cli/
