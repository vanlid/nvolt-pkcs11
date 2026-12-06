# Plan C — Windows sealers: TPM (wolfPKCS11) and YubiKey FIDO2 hmac-secret

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `seal.Sealer` implementations `tpm` and `fido2` so the PC's TPM machine and the YubiKey machine can hold an ML-KEM seed sealed by a symmetric hardware secret.

**Architecture:** `tpm`: an AES-256 secret-key object on the same PKCS#11 token (wolfPKCS11 TPM backend), `CKM_AES_GCM` for seal/unseal, via the existing `internal/pkcs11` session code. `fido2`: Windows `webauthn.dll` (`WebAuthNAuthenticatorMakeCredential` once, `WebAuthNAuthenticatorGetAssertion` with the hmac-secret/PRF extension), Windows-only build tag; derived 32-byte secret → AES-256-GCM.

**Tech Stack:** Go, existing PKCS#11 layer (`internal/pkcs11`), `golang.org/x/sys/windows` for webauthn.dll calls.

**Spec:** design §7.1 sealers table (TPM, YubiKey rows).

## Global Constraints
- Depends on plan A. Worktree `~/dev/work/nvolt-c`, branch `feat/hybrid-mobile-c`.
- **No Windows machine is available to the agent** (PC is off). Everything Windows-only must cross-compile (`GOOS=windows GOARCH=amd64 go build ./...`), have unit tests for all logic that isn't the DLL/TPM call, and land as a numbered step on the user checklist.
- PKCS#11 AES path is tested against **SoftHSM2** in Docker on the Mac (`softhsm2` supports `CKM_AES_GCM`), behind tag `softhsm`.
- PIV slot 9D on the YubiKey is never written, regenerated or reset. FIDO2: create exactly one credential, RP ID `nvolt.local`, user name = machine ID; store credential ID + salt in the sealed blob header.
- If the TPM token rejects AES-256 key generation or `CKM_AES_GCM`: fall back to `CKM_AES_KEY_GEN` with 128-bit key **only** with a printed warning `TPM supports only AES-128 for sealing (≈64-bit post-quantum margin)`; if AES is not supported at all, `machine upgrade --sealer tpm` errors and suggests `--sealer software`.

## Review Focus
1. FIDO2 credential deleted from the key (or YubiKey reset) → unseal error says the seed is unrecoverable and how to recover (re-run `machine upgrade --force` after another machine re-grants).
2. hmac-secret unsupported by the installed webauthn.dll (older Windows) → clear error naming the Windows build requirement, detected before creating any credential.
3. Two TPM machines/users on one PC → sealing key object label includes the machine ID; no collision.
4. PKCS#11 session already logged in by the RSA decrypt path → AES operations reuse it, no second PIN prompt.
5. Blob header parsing on a truncated/corrupt file → error, never panic.

---

### Task 1: PKCS#11 AES-GCM sealer (`tpm`)

**Files:** Create `internal/keyprovider/seal_pkcs11.go`, `seal_pkcs11_softhsm_test.go`; Modify `internal/pkcs11/session.go` (add `GenerateAESKey(label string, bits int)`, `FindSecretKey(label)`, `EncryptAESGCM`, `DecryptAESGCM`), `internal/pkcs11/types.go` (constants `CKM_AES_KEY_GEN`, `CKM_AES_GCM`, `CKK_AES`, `CKO_SECRET_KEY`, `CKA_VALUE_LEN`).

**Interfaces — Produces:** `func NewPKCS11Sealer(src *types.KeySource, machineID string) (seal.Sealer, error)`; key label `nvolt-pq-seal-<machineID>`; `Name() == "tpm"`.
- [ ] **Step 1: Failing tests** (`-tags softhsm`, Docker SoftHSM2 token initialised by a test helper script `scripts/softhsm-test.sh`): `TestPKCS11SealerRoundTrip`, `TestPKCS11SealerReusesKey`, `TestPKCS11SealerWrongToken`, `TestAES128FallbackWarns` (mock mechanism list).
- [ ] **Step 2:** `scripts/softhsm-test.sh go test -tags softhsm ./internal/keyprovider/` → FAIL. **Step 3:** implement. **Step 4:** PASS; `GOOS=windows go build ./...` OK.
- [ ] **Step 5:** Commit `feat(seal): PKCS#11 AES-GCM sealer for TPM tokens`.

### Task 2: FIDO2 hmac-secret sealer (`fido2`, Windows)

**Files:** Create `internal/keyprovider/seal_fido2.go` (blob format, HKDF, AES — portable, tested), `seal_fido2_windows.go` (webauthn.dll calls), `seal_fido2_other.go` (returns "fido2 sealer is Windows-only in this release"), `seal_fido2_test.go`.

**Interfaces — Produces:** `func NewFIDO2Sealer(machineID string) (seal.Sealer, error)`; internal seam `type hmacSecretDevice interface{ Create(rpID, user string) (credID []byte, err error); Derive(credID, salt []byte) ([]byte, error) }` so blob logic is tested with a fake device.
- [ ] **Step 1: Failing tests:** `TestFIDO2BlobRoundTripFakeDevice`, `TestFIDO2CorruptHeader` (Review Focus 5), `TestFIDO2DifferentSaltPerSeal`.
- [ ] **Step 2:** FAIL. **Step 3:** implement portable part + Windows DLL binding (check `WebAuthNGetApiVersionNumber()`; require the version that exposes hmac-secret/PRF in GetAssertion, else Review Focus 2 error).
- [ ] **Step 4:** `go test ./...` PASS; `GOOS=windows GOARCH=amd64 go build ./...` OK.
- [ ] **Step 5:** Commit `feat(seal): YubiKey FIDO2 hmac-secret sealer (Windows webauthn.dll)`.

### Task 3: Wire into `machine upgrade --sealer auto` + release artifact

**Files:** Modify `internal/keyprovider/pq.go` (`SealerFor` returns these), `.github/workflows/release.yml` only if a new DLL/lib must be bundled (webauthn.dll is part of Windows; nothing to bundle expected).
- [ ] **Step 1: Failing test:** `TestSealerForPKCS11WolfIsTPM`, `TestSealerForPKCS11OpenSCIsFIDO2`.
- [ ] **Steps 2–4**, **Step 5:** Commit; push `feat/hybrid-mobile-c`; add checklist items 1–2 (index) with exact commands to `docs/superpowers/notes/2026-12-user-checklist.md`.
