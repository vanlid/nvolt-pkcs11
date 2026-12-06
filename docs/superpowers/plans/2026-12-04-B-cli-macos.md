# Plan B — CLI commands + macOS Secure Enclave machine

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The CLI can upgrade a machine to hybrid, write v2 on push/grant, enforce the policy, rotate a project key, and the Mac mini can be a P-256 Secure Enclave machine with its ML-KEM seed in the login keychain.

**Architecture:** CLI commands in `internal/cli` call `pkg/core/vaultops` (plan A). A loader `internal/keyprovider/pq.go` picks the sealer from `machine-info.json` and returns `hybrid.PQKey`. macOS: a Swift helper `nvolt-se` (built by `make nvolt-se`, installed next to `nvolt`) does Secure Enclave key creation and ECDH; Go talks to it over stdin/stdout JSON. Login keychain via `/usr/bin/security` with the secret on **stdin** (`security -i`), never in argv.

**Tech Stack:** Go, Swift 6 (`swiftc`, CryptoKit), `/usr/bin/security`.

**Spec:** design §7.1 (sealers table, macOS rows), §7.4; plan A interfaces.

## Global Constraints
- Depends on plan A merged into `feat/hybrid-mobile`. Work in worktree `~/dev/work/nvolt-b`, branch `feat/hybrid-mobile-b`.
- SE key blob: `~/.nvolt/se/<machine-id>.key` (0600), CryptoKit `dataRepresentation`. Tested 2026-12-04: works from an unsigned `swiftc` binary, 284-byte blob, ECDH OK.
- Login keychain item: service `nvolt-pq`, account `<machine-id>`, value = hex seed. Locked keychain (`-25308`/`errSecInteractionNotAllowed`, or `security` exit 36/51) → error text: `login keychain is locked (ssh session?) — run: security unlock-keychain ~/Library/Keychains/login.keychain-db`.
- `machine-info.json` gains `key_source.pq_sealer`: `software` | `keychain` | `tpm` | `fido2`.
- Tests that need the Secure Enclave or keychain are build-tagged `darwin && integration` and run on the Mac with `go test -tags integration ./...`; plain `go test ./...` must pass on Linux CI.
- Only the test vault `vanlid/nvolt-test-vault` is used for live runs, cloned via `nvolt` into a temp `HOME` (`HOME=$(mktemp -d)`), so the real `~/.nvolt` and machine identity are never changed.

## Review Focus
1. `machine upgrade` run twice → second run is a no-op with a message, never a second ML-KEM key (that would orphan existing v2 wraps).
2. `machine upgrade` with no network / push rejected → local sealed file and pushed `pq` block stay consistent (write sealed file only after a successful push, or roll back).
3. `rotate` interrupted half-way (one secret failed to re-encrypt) → old master key wraps are still valid; nothing pushed.
4. `nvolt-se` missing or not executable → clear error naming `make nvolt-se`, not a JSON decode error.
5. Keychain locked over ssh → message from Global Constraints, exit non-zero, no partial state.

---

### Task 1: PQ loader + `nvolt machine upgrade`

**Files:** Create `internal/keyprovider/pq.go`, `internal/keyprovider/pq_test.go`, `internal/cli/machine_upgrade.go`, test; Modify `internal/cli/machine.go` (register subcommand), `internal/vault/secrets.go` (`UnwrapMasterKey` uses `LoadPQKey`).

**Interfaces — Produces:**
```go
func LoadPQKey(machineID string) (hybrid.PQKey, error)          // nil,nil if machine has no pq block
func SealerFor(src *types.KeySource) (seal.Sealer, error)        // software | keychain | (tpm|fido2 → plan C, until then "not built")
```
`nvolt machine upgrade [--sealer auto|software|keychain|tpm|fido2]`: auto = keychain on darwin with SE key, tpm for pkcs11+wolf module, fido2 for pkcs11+OpenSC (YubiKey), else software. Steps: generate seed → seal → publish `pq` in `machines/<id>.json` for every vault the machine belongs to (org vaults under `~/.nvolt/orgs/*/*`, plus the current project vault) → for each env where this machine has a wrap: unwrap (v1) and `WrapFor` itself (now v2) → commit/push → write sealed file.
- [ ] **Step 1: Failing tests:** `TestUpgradeSoftwareMachine` (temp HOME + temp vault: afterwards machine JSON has `pq`, own wraps are v2 and unwrap), `TestUpgradeIdempotent`, `TestLoadPQKeyNoPQ`, `TestUnwrapV2ViaCLIPath`.
- [ ] **Step 2:** FAIL. **Step 3:** implement. **Step 4:** `go test ./...` PASS.
- [ ] **Step 5:** Commit `feat(cli): machine upgrade (ML-KEM key + sealer)`.

### Task 2: push/grant/sync write v2; `vault policy`; `status`

**Files:** Modify `internal/cli/{push.go,sync.go,machine.go,status.go}`; Create `internal/cli/vault_policy.go` + tests.
- `nvolt vault policy [--min-scheme v1|hybrid]` (no flag → print). Setting `hybrid` refuses if any machine with access has no `pq` (lists them).
- `status` adds a column per env: `v1` / `v2`, and a warning line `N v1 wraps remain (policy hybrid)` when applicable.
- [ ] **Step 1: Failing tests:** `TestPushWritesV2ForPQMachines`, `TestGrantRefusedUnderHybridPolicy`, `TestPolicySetRefusesWhenV1MachinesHaveAccess`, `TestStatusShowsWrapVersions`.
- [ ] **Steps 2–4:** FAIL → implement → `go test ./...` PASS.
- [ ] **Step 5:** Commit `feat(cli): v2 on push/grant, vault policy, status shows wrap versions`.

### Task 3: `nvolt rotate`

**Files:** Create `internal/cli/rotate.go`, `rotate_test.go`; core helper `vaultops.Rotate(env, oldKey, newKey, grantedBy)` in `pkg/core/vaultops/rotate.go`.
`nvolt rotate [-p project] [-e env | --all-envs]`: unwrap old key → new 32-byte key → decrypt+re-encrypt every secret in memory → only if all succeed, write secrets + `WrapFor` every machine that had access (per policy) → update `KeyInfo` → commit/push once.
- [ ] **Step 1: Failing tests:** `TestRotateReencryptsAll` (old key can no longer open new secret files; new key can), `TestRotateKeepsAccessList`, `TestRotateAbortsOnBadSecret` (Review Focus 3: corrupt one secret file → error, files unchanged).
- [ ] **Steps 2–4**, **Step 5:** Commit `feat(cli): rotate project master key`.

### Task 4: Secure Enclave helper + P-256 machine init (macOS)

**Files:** Create `tools/nvolt-se/main.swift`, `internal/keyprovider/se_darwin.go`, `se_other.go`, `se_darwin_integration_test.go`; Modify `Makefile` (target `nvolt-se`), `internal/cli/machine_setup.go` (`--key-type p256 --secure-enclave`).

**Interfaces — Produces:**
```
nvolt-se create --out <blob-path>          → stdout {"public_key_der_b64": "..."}
nvolt-se ecdh --key <blob-path>            stdin {"peer_b64": "<65-byte point>"} → stdout {"shared_b64": "..."}
```
```go
func NewSecureEnclaveKey(blobPath string) (hybrid.ClassicalKey, []byte /*pub DER*/, error) // darwin only
```
`nvolt machine init --key-type p256 --secure-enclave` (fresh `HOME` or after `machine rm`): creates SE key + ML-KEM seed in login keychain in one go (`pq_sealer: keychain`), writes machine JSON with `key_type: p256` + `pq`.
- [ ] **Step 1: Failing test** (integration, darwin): `TestSecureEnclaveECDHMatchesSoftware` (helper ECDH with an ephemeral software key equals software-side ECDH), `TestKeychainSealerRoundTrip` (service `nvolt-pq-test`, cleaned up).
- [ ] **Step 2:** `make nvolt-se && go test -tags integration ./internal/keyprovider/` → FAIL. **Step 3:** implement. **Step 4:** PASS; `go test ./...` on Linux-equivalent (`GOOS=linux go vet ./...`) still OK.
- [ ] **Step 5:** Commit `feat(macos): Secure Enclave P-256 machine + login-keychain PQ sealer`.

### Task 5: Live check on the Mac against the test vault

- [ ] **Step 1:** In a temp `HOME`: `nvolt machine init --key-type p256 --secure-enclave --name test-mac-se`, `nvolt vault init`/clone `vanlid/nvolt-test-vault`, `nvolt push -k HELLO=world -p demo`, `nvolt pull -p demo` → `HELLO=world`; `nvolt status` shows `v2`. Second temp HOME with a software machine: join, get granted (v2 after `machine upgrade`), pull → `HELLO=world`. `nvolt vault policy --min-scheme hybrid` succeeds; `nvolt rotate -p demo` → both still read `HELLO`.
- [ ] **Step 2:** Record commands + output in `docs/superpowers/notes/2026-12-B-live-check.md`; commit; push branch `feat/hybrid-mobile-b`.
