#!/usr/bin/env bash
# swtpm-ci-tests.sh [purego|static|all]
# swtpm-ci-tests.sh regress [runs]      (item-16 thread regression, repeated)
# swtpm-ci-tests.sh migrate             (item-19 B: 2.1-written store opened by 2.2;
#                                        needs WOLF_PINS_OLD on scripts/swtpm-test.sh)
# swtpm-ci-tests.sh legacy              (item-24 C: rc1-written store migrated to the
#                                        TPM-sealed scheme; needs NVOLT_RC1_MODULE)
#
# Runs the swtpm-gated TPM tests. Expects the environment scripts/swtpm-test.sh
# (locally, in Docker) or the tpm-swtpm CI job sets up: swtpm on :2321/:2322,
# the TPM_INTERFACE=swtpm module at internal/pkcs11/dist/module.bin
# (NVOLT_SWTPM_MODULE) with its static archives in internal/pkcs11/dist/static,
# NVOLT_TEST_SWTPM=1 NVOLT_TEST_TPM=1, WOLFPKCS11_TOKEN_PATH, NVOLT_CONFIG and
# NVOLT_PKCS11_PIN / NVOLT_SWTPM_PIN.
#
#   scripts/swtpm-test.sh scripts/swtpm-ci-tests.sh          # both loaders, local
#   scripts/swtpm-test.sh scripts/swtpm-ci-tests.sh purego   # purego only
#   scripts/swtpm-test.sh scripts/swtpm-ci-tests.sh regress 10  # thread regression x10 per loader
#
# Both loader passes share one swtpm + token store, so packages run with -p 1
# (one process talks to the TPM at a time) and the tests are idempotent on an
# already-initialized token.
#
# The tests (all skip without NVOLT_TEST_SWTPM, so plain `go test ./...` is
# unaffected):
#   internal/pkcs11      TestSwtpmListTokens, TestSwtpmRSAKeygenOAEP, TestSwtpmAESGCM,
#                        TestSwtpmECDH (items 19-20: P-256/P-384 keygen with the TPM template,
#                        20 ECDH rounds each == crypto/ecdh, no derived-object leak),
#                        TestSwtpmThreadAffinity + TestSwtpmConcurrentCallers (item 16
#                        regression), TestCgo* (tpm_static, NVOLT_TEST_TPM),
#                        TestSwtpmSealed* (item 24 B: TPM-sealed token key: wrong PIN
#                        counted by the TPM, set-PIN re-seal, lockout, empty PIN,
#                        copied store on another swtpm, no legacy downgrade)
#   internal/keyprovider TestPKCS11SealerSwtpm (tpm seed sealer, AES-256-GCM),
#                        TestPKCS11SealerSwtpmBound (item 20G: bound NVPQ2 blobs, binding
#                        and tamper refusal on the real token), TestForgetTokenObjectsSwtpm
#                        (item 26: machine forget destroys EC/RSA key pairs and seal keys)
#   internal/cli         TestSwtpmCLIEndToEnd (built binary: generate/init/join/push/
#                        machine upgrade --sealer tpm/run/pull on a local vault),
#                        TestSwtpmCLIECEndToEnd (items 19-20: TPM P-256 (default type) and
#                        P-384: generate, machine init --pkcs11, join, grant from a software
#                        machine as classical-v1, run/push, machine upgrade --sealer tpm ->
#                        hybrid-v1), TestSwtpmCLISealedSeedVaultCopy (item 20G: upgrade
#                        --sealer tpm --publish-sealed, run from the vault copy with no
#                        local cache, fresh home on the same token, tampered copy refused),
#                        TestSwtpmForgetCLI (item 26: machine forget <id> --yes in process:
#                        key pair, seal key, sealed file and machine-info gone);
#                        TestSwtpmCLISealerTwoProcesses (rc2 blocker: upgrade --sealer tpm,
#                        then run in fresh processes; a TPM proxy checks every TPM2_Unseal
#                        is response-encrypted by a separate, non-authorizing session);
#                        each e2e run uses its own token store
set -euo pipefail
: "${NVOLT_TEST_SWTPM:?run inside scripts/swtpm-test.sh or the tpm-swtpm CI job}"
# The TPM is swtpm, so test binaries may open the built-in wolfPKCS11-TPM
# module (internal/testguard refuses it otherwise).
export NVOLT_TEST_BUILTIN_MODULE=1

mode=${1:-all}

# TPM dictionary-attack parameters (rc2 item 24 B): the module's sealed token
# key is DA-protected, and a fresh swtpm locks out after 3 wrong PINs for 1000
# s. Allow many tries with a 1 s recovery so tests that use a wrong PIN on
# purpose do not lock the TPM for the tests after them (the lockout test sets
# its own limit and restores this). The lockout hierarchy auth is empty here.
if command -v tpm2_dictionarylockout >/dev/null 2>&1; then
	tpm2_dictionarylockout -T swtpm:host=127.0.0.1,port=2321 -s -n 1000 -t 1 -l 1 >/dev/null 2>&1 || echo "swtpm: could not set DA parameters" >&2
	tpm2_dictionarylockout -T swtpm:host=127.0.0.1,port=2321 -c >/dev/null 2>&1 || true
fi
pkgs=(./internal/pkcs11/ ./internal/keyprovider/ ./internal/cli/)
run='Swtpm|Cgo'
status=0

# TestSwtpmConcurrentCallers runs last, in its own step per loader: on a loader
# that does not serialise module calls (pre item-16) the racing calls leave the
# swtpm/token in a broken state (later C_Initialize: CKR_DEVICE_ERROR), which
# would otherwise fail every test after it for an unrelated reason.
want() { [ "$mode" = "$1" ] || [ "$mode" = all ]; }

# swtpm's socket interface has no resource manager (unlike /dev/tpmrm0 or
# Windows TBS, which flush a client's handles when it disconnects), so a process
# that exits without flushing (e.g. a C_Finalize that failed on the wrong
# thread) leaves its SRK/session loaded; after 3 such leaks the simulator is out
# of object slots and every later C_Initialize fails with CKR_FUNCTION_FAILED.
# Report and flush leftovers between steps (tpm2-tools' swtpm TCTI) so each step
# starts clean; a healthy run leaks nothing.
flush_tpm() {
	command -v tpm2_getcap >/dev/null 2>&1 || return 0
	local tcti=swtpm:host=127.0.0.1,port=2321 leaked
	leaked=$(tpm2_getcap -T "$tcti" handles-transient 2>/dev/null | grep -c 0x || true)
	if [ "${leaked:-0}" != 0 ]; then
		echo "swtpm: WARNING: $1 left $leaked transient object(s) loaded on the TPM (flushing)" >&2
	fi
	tpm2_flushcontext -T "$tcti" -t >/dev/null 2>&1 || true
	tpm2_flushcontext -T "$tcti" -l >/dev/null 2>&1 || true
	tpm2_flushcontext -T "$tcti" -s >/dev/null 2>&1 || true
}
# regress [runs]: the item-16 thread regression only, <runs> fresh processes
# per loader and test (default 10), flushing the TPM between runs; prints one
# SWTPM-THREAD line per run and a summary. Exit 1 if any run failed.
if [ "$mode" = regress ]; then
	runs=${2:-10}
	declare -A ok fail
	for test in TestSwtpmThreadAffinity TestSwtpmConcurrentCallers; do
		for tags in pkcs11 tpm_static; do
			cgo=0; [ "$tags" = tpm_static ] && cgo=1
			k="$test/$tags"; ok[$k]=0; fail[$k]=0
			for i in $(seq 1 "$runs"); do
				if out=$(CGO_ENABLED=$cgo go test -count=1 -vet=off -tags "$tags" -run "^$test\$" -v ./internal/pkcs11/ 2>&1); then
					ok[$k]=$((ok[$k] + 1))
				else
					fail[$k]=$((fail[$k] + 1)); status=1
				fi
				line=$(printf '%s\n' "$out" | grep -oE 'SWTPM-THREAD.*' || printf '%s\n' "$out" | grep -E 'swtpm_test.go|signal|panic' | head -1)
				echo "[$k #$i] ${line:-no output}"
				flush_tpm "$k #$i"
			done
		done
	done
	echo "== summary (runs passed/failed per test and loader)"
	for k in "${!ok[@]}"; do echo "  $k: ${ok[$k]} passed, ${fail[$k]} failed"; done | sort
	exit $status
fi

# migrate: the wolfPKCS11 2.1 -> 2.2 token store backup end to end
# (TestSwtpmTokenStoreMigration, purego binaries embedding each module).
if [ "$mode" = migrate ]; then
	: "${NVOLT_SWTPM_MODULE_OLD:?migrate needs the 2.1 module: WOLF_PINS_OLD=<versions.env> scripts/swtpm-test.sh ...}"
	CGO_ENABLED=0 go test -count=1 -vet=off -tags pkcs11 -run '^TestSwtpmTokenStoreMigration$' -v ./internal/cli/ || status=1
	flush_tpm "migrate"
	exit $status
fi

# legacy: item 24 C, a token store written by the REAL released rc1 module
# (NVOLT_RC1_MODULE: wolfpkcs11-tpm-linux-<arch>.so of v1.0.25.2-rc1, built
# for /dev/tpmrm0) is migrated by this build (TestSwtpmLegacyRc1Migration;
# TestSwtpmCLILegacyHybridMigration: hybrid machine, pq keypair rotation).
# scripts/testdata/devtpm-shim.c connects the rc1 module to swtpm.
if [ "$mode" = legacy ]; then
	: "${NVOLT_RC1_MODULE:?legacy needs NVOLT_RC1_MODULE (scripts/swtpm-test.sh: NVOLT_SWTPM_RC1=<path to the rc1 .so>)}"
	shim=$(mktemp -d)/devtpm-shim.so
	gcc -shared -fPIC -o "$shim" scripts/testdata/devtpm-shim.c -ldl
	NVOLT_TPM_SHIM=$shim CGO_ENABLED=0 go test -count=1 -vet=off -tags pkcs11 -run '^TestSwtpmLegacyRc1Migration$' -v ./internal/pkcs11/ || status=1
	flush_tpm "legacy (module)"
	NVOLT_TPM_SHIM=$shim CGO_ENABLED=0 go test -count=1 -vet=off -tags pkcs11 -run '^TestSwtpmCLILegacyHybridMigration$' -v ./internal/cli/ || status=1
	flush_tpm "legacy (cli)"
	exit $status
fi

export NVOLT_SWTPM_SKIP_CONCURRENT=1
if want purego; then
	echo "== swtpm: purego loader (-tags pkcs11, module dlopened from $NVOLT_SWTPM_MODULE)" >&2
	CGO_ENABLED=0 go test -p 1 -count=1 -vet=off -tags pkcs11 -run "$run" -v "${pkgs[@]}" || status=1
	flush_tpm "purego pass"
fi
if want static; then
	echo "== swtpm: cgo static loader (-tags tpm_static, module linked in)" >&2
	CGO_ENABLED=1 go test -p 1 -count=1 -vet=off -tags tpm_static -run "$run" -v "${pkgs[@]}" || status=1
	flush_tpm "static pass"
fi
unset NVOLT_SWTPM_SKIP_CONCURRENT
if want purego; then
	echo "== swtpm: concurrent callers, purego loader" >&2
	CGO_ENABLED=0 go test -count=1 -vet=off -tags pkcs11 -run 'TestSwtpmConcurrentCallers' -v ./internal/pkcs11/ || status=1
	flush_tpm "purego concurrent"
fi
if want static; then
	echo "== swtpm: concurrent callers, cgo static loader" >&2
	CGO_ENABLED=1 go test -count=1 -vet=off -tags tpm_static -run 'TestSwtpmConcurrentCallers' -v ./internal/pkcs11/ || status=1
	flush_tpm "static concurrent"
fi
exit $status
