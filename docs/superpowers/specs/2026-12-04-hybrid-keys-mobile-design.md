# Hybrid (post-quantum) machine keys + Android/iOS apps — design

Status: **approved 2026-12-04** · 2026-12-04 · branch `feat/hybrid-mobile`

## 1. Intent and why

The vault (`vanlid/secrets` and project `.nvolt/` vaults) lives on GitHub forever, including its
git history. Today each project master key is wrapped per machine with **RSA-2048 OAEP-SHA256**.
Hardware (TPM, YubiKey) protects the private keys against *theft*, but a future quantum computer
can *compute* an RSA/EC private key from the public key that sits in the repo ("harvest now,
decrypt later"). Early Dec 2026 the NSA and large vendors pushed for faster PQC migration; a
theoretical quantum attack on lattice problems (not practical for ML-KEM parameters) shows why
the answer is **hybrid**: classical + ML-KEM, so an attacker has to break both.

The user also wants to use the vault from phones (Pixel 10, iPhone) with **hardware-locked keys
only**, and a shared code base so the CLI and apps never disagree about formats.

Success = (1) the fork can create and read hybrid wraps for RSA (TPM/YubiKey/file) and new P-256
machines; (2) the Mac mini becomes a hardware machine (Secure Enclave); (3) Android and iOS apps
can join as hardware machines, list, decrypt, add/edit secrets and grant, against both org vaults
and project vaults; (4) everything still reads existing v1 vaults.

## 2. Goals

- **Wrap format v2 (hybrid)** next to v1. Reading both; writing v2 for every machine that has a PQ key.
- **New classical key type P-256 (ECDH)** for Apple Secure Enclave and Android StrongBox.
- **ML-KEM-768** second lock per machine; its private seed is stored **only on the device**, sealed
  with a **symmetric hardware secret** (never with the machine's RSA/EC key — that would collapse
  the hybrid back to one quantum-breakable lock).
- Commands an end user needs to migrate later: `machine upgrade` (add PQ key), grant/re-wrap in v2,
  `rotate` (new project master key, re-encrypt secrets), vault policy `min_scheme`.
- **Shared Go core** used by the CLI and, via `gomobile bind`, by both apps.
- Android app (Kotlin/Compose) and iOS app (SwiftUI): repos → projects → environments → keys;
  reveal with biometrics; add/edit/delete; join as machine; grant other machines; git sync.

## 3. Non-goals

- **Migrating the user's real vaults** (`vanlid/secrets`, work repos). Done by the user afterwards.
  Work-repo vaults are used by colleagues on upstream nvolt and must stay v1-readable.
- ML-KEM *inside* hardware (iOS 26 Secure Enclave may support it) — later enhancement; the
  interface must allow it, v1 of this work does not use it.
- NFC YubiKey on phones (free Apple ID has no NFC entitlement; phones use their own chip).
- App Store / Play Store publishing. Android: sideload APK via adb. iOS: Sideloadly (free Apple ID,
  7-day re-sign, already running on the Mac mini).
- Upstreaming to `iluxav/nvolt`.

## 4. Anti-goals (a failure even if it "works")

- Any path where the ML-KEM seed is recoverable with only quantum-breakable material
  (e.g. sealed with RSA/EC, or stored in the repo).
- A machine silently getting a v1 wrap when it has a PQ key, or when the vault's `min_scheme` is hybrid.
- Breaking v1 readers: existing machines with the current release must keep working on vaults
  that contain only v1 wraps.
- Secrets or tokens written to logs, crash reports, or app backups (Android `allowBackup=false`,
  iOS `ThisDeviceOnly` items).
- Two implementations of the crypto/format (CLI vs apps) that can drift.

## 5. Constraints

- Go module `github.com/iluxav/nvolt`, `go 1.24.3` in go.mod is a **minimum** and stays unless a
  dependency (go-git, gomobile) requires more — then raise it to exactly that. Everything needed is
  stdlib in 1.24: `crypto/ecdh` (1.20), `crypto/mlkem`, `crypto/hkdf` (1.24). **Build** toolchain is
  separate: CI (`ci.yml`) and releases (`release.yml` `GO_VERSION`) are pinned to 1.24.3, which no
  longer gets security fixes → build with a current supported Go (1.27.x; Mac has 1.27.4), keep the
  go.mod minimum (decided 2026-12-04).
- Existing types: `MachineInfo{id, public_key(PEM), fingerprint, hostname, description, created_at, key_source}`,
  `WrappedKey{machine_id, public_key_fingerprint, wrapped_key(b64), granted_by, granted_at}`,
  `EncryptedSecret{version, data, nonce, tag}` (AES-256-GCM, 12-byte random nonce, no AAD).
  Fingerprint = `"SHA256:" + base64(sha256(PKIX DER))` — use the same for P-256 SPKI.
- `keyprovider.LoadDecrypter()` returns a `crypto.Decrypter` (software PEM or PKCS#11 with
  OAEP native/raw fallback). `internal/git` shells out to `git` (fine for CLI; phones need go-git).
- Windows `nvolt.exe` (TPM via bundled wolfPKCS11 v2.1.0 / wolfSSL v5.9.2, YubiKey via OpenSC) is
  built by `.github/workflows/release.yml`; Windows hardware can only be tested by the user on the PC.
- Work happens on the **Mac mini** (M4, macOS 15.8.1, 16 GB, Docker, brew, Go, gh, tmux, xcodes,
  Claude Code) so the PC can be off. Xcode 26 to be installed via `xcodes`.

## 6. Approaches considered

| Topic | Options | Chosen | Why |
|---|---|---|---|
| PQ strength | stay RSA/EC · PQ only · **hybrid** | hybrid | RSA/EC certainly fall to quantum; lattices have a fresh theoretical crack; hybrid needs both broken |
| Phone classical key | RSA (Android only) · **P-256** | P-256 | iPhone Secure Enclave only does P-256; one type for both phones and the Mac; stronger than RSA-2048 |
| Sealing the ML-KEM seed | with machine RSA/EC key · **symmetric hardware secret** | symmetric | asymmetric sealing is quantum-breakable (user's point) |
| Code sharing | KMP for phones + Go CLI · separate apps + vectors · **Go core + gomobile** | Go core | one implementation of formats/crypto; Go stdlib has everything; go-git is pure Go |
| Repo layout | **monorepo (fork)** · separate app repo | monorepo | format change + CLI + apps land in one commit; vectors test all |
| Where to build | PC/WSL · cloud · **Mac mini** | Mac | always on; Xcode, Secure Enclave and Android SDK all native there |

## 7. Design

### 7.1 Cryptography

**Machine keys** (per machine):
- classical: `rsa` (existing: file / TPM / YubiKey PIV) or `p256` (new: Secure Enclave, StrongBox, software for tests)
- PQ: ML-KEM-768 keypair; public encapsulation key published, 64-byte seed kept on device, sealed.

**Wrap v2** for (machine M, project P, environment E, master key K):
1. classical share `c`:
   - rsa: `c = random 32 bytes`, `classical_ct = RSA-OAEP-SHA256(M.rsa_pub, c)`
   - p256: ephemeral P-256 key `e`; `c = ECDH(e, M.p256_pub)`; `classical_ct = e.pub` (uncompressed point)
2. PQ share: `(ss, pq_ct) = ML-KEM-768.Encapsulate(M.mlkem_pub)`
3. `KEK = HKDF-SHA256(ikm = c || ss, salt = "", info = "nvolt/wrap/v2" || len-prefixed(M.id, P, E, classical_ct, pq_ct))`
4. `wrapped_key = AES-256-GCM(KEK, nonce = random 12, plaintext = K, aad = info)`

Unwrap: device's classical provider recovers `c` (RSA decrypt / ECDH in hardware), PQ provider
unseals the seed and decapsulates `ss`, recompute KEK, open GCM. Wrong/missing either share fails.

**Sealing the ML-KEM seed** (interface `Sealer{Seal([]byte) ([]byte, error); Unseal([]byte) ([]byte, error)}`),
blob stored at `~/.nvolt/pq/<machine-id>.sealed` (CLI) or app-private storage — never in a repo:

| Machine | Sealer |
|---|---|
| software (file key) | AES-256-GCM with key = HKDF(private key PEM bytes) — same theft exposure as the file key itself, quantum-safe |
| TPM (Windows, wolfPKCS11) | AES-256 secret-key object on the TPM token + CKM_AES_GCM, **if wolfPKCS11 2.1 TPM backend supports it** (spike); fallback: TPM2 seal (TPM2_Create sealed data object, AES-256 parent when the fTPM supports it, else AES-128 + logged warning) |
| YubiKey | FIDO2 `hmac-secret`: credential created once, salt stored in the blob header; derived 32-byte key → AES-256-GCM. Touch + PIN. Separate from PIV slot 9D (9D is never modified). **Windows PC only** (user decision; no blob export/sync). PC is Windows 11 26H2 (build 26300), webauthn.dll 10.0.26100.9278 → use the **webauthn.dll** hmac-secret/PRF path (no admin); early spike confirms, libfido2 only as fallback. |
| macOS (Apple silicon) | **login keychain** (legacy file keychain; AES-256 under a key derived from the login password). **User decision 2026-12-04.** The data-protection keychain was tested: unsigned/ad-hoc CLI gets `-34018` (needs entitlements a free Apple ID can't give a CLI). Not chip-bound, but quantum-safe and theft needs the login password. Over ssh/tmux the keychain may be locked (`-25308`): nvolt must detect this and say `security unlock-keychain` |
| iOS | Keychain item `WhenUnlockedThisDeviceOnly`, access control `.userPresence` |
| Android | StrongBox AES-256-GCM key (`setIsStrongBoxBacked(true)`, `setUserAuthenticationRequired(true)`) |

**AES for secrets** stays AES-256-GCM (v1 `EncryptedSecret`, unchanged). AES-GCM-SIV / XChaCha
are noted as possible future improvements only.

### 7.2 Data formats (JSON, all additive)

`machines/<id>.json` gains:
```json
"key_type": "rsa" | "p256",            // absent = "rsa"
"pq": { "alg": "ml-kem-768", "public_key": "<b64>", "fingerprint": "SHA256:…", "sealer": "tpm|fido2|keychain|strongbox|software" }
```
`wrapped_keys/<env>/<id>.json` v2:
```json
{ "version": 2, "scheme": "hybrid-v1", "machine_id": "…",
  "classical": { "alg": "rsa-oaep-sha256" | "p256-ecdh", "public_key_fingerprint": "…", "ct": "<b64>" },
  "pq": { "alg": "ml-kem-768", "public_key_fingerprint": "…", "ct": "<b64>" },
  "nonce": "<b64>", "wrapped_key": "<b64>", "granted_by": "…", "granted_at": "…" }
```
v1 files have no `version` → treated as v1.

**Versioning rule (decided 2026-12-04):** the version number describes the *file structure*; the
algorithms are named inside it. There is exactly one new version, **v2 = hybrid**: classical `alg`
`rsa-oaep-sha256` or `p256-ecdh`, plus `pq` `alg` `ml-kem-768`. P-256 has no version of its own and
no non-hybrid variant (v1's direct RSA-OAEP of the master key can't work with EC, and a P-256-only
wrap would only add a weaker option). Later algorithm changes (ML-KEM in the Secure Enclave, another
PQ KEM) are new `alg` values in v2; v3 only if the structure changes (e.g. a third lock).

**Old binaries fail closed (decided 2026-12-04).** Current release and upstream rewrite *all* wraps as
RSA v1 on push/grant and choke on non-RSA `public_key`s. So a vault that contains any v2-era machine
(P-256, or a `pq` block) must make old binaries **error, not downgrade**: the first v2 write adds a
marker file in `machines/` (`machines/!requires-nvolt-hybrid.json`) that old binaries cannot wrap
for, with a readable message in it. New binaries skip it. *(Plan A fix-wave: old binaries skip
unparsable machine files silently, so the marker parses as a machine whose `id` points from
`wrapped_keys/<env>/` back to the marker itself and whose `public_key` is a foreign PEM block: old
push/sync meet it first and error before writing any wrap. Old `machine grant` of a single RSA
machine is not blocked; new binaries' `Vault.Audit` reports such v1 wraps.)* Consequence: every machine
that *writes* to such a vault needs the new build. Work-repo vaults (colleagues on upstream) are never
given v2 machines (non-goal), so they are unaffected. Vault policy: `policy.json` next to `machines/` (org vault: repo root; project vault: `.nvolt/`):
`{"min_scheme": "v1" | "hybrid"}` (absent = v1). *(Plan A ruling: separate file instead of `config.json`, so old binaries never misread it.)*

Golden test vectors in `testdata/vectors/` (deterministic seeds/randomness via test hooks): wrap
v1/v2 for rsa and p256, sealed-blob headers, policy cases. Go tests run them; apps' unit tests run
the same vectors through the gomobile API.

### 7.3 Shared Go core

Move format/crypto/vault logic into an importable package (e.g. `pkg/core`) with **no** cgo and no
`os/exec`; CLI keeps PKCS#11/TPM/Keychain providers. Hardware boundary:

```go
type ClassicalKey interface { Type() string; PublicSPKI() []byte; Recover(classicalCT []byte) ([]byte, error) } // RSA decrypt or ECDH
type Sealer interface { Name() string; Seal(seed []byte) ([]byte, error); Unseal(blob []byte) ([]byte, error) }
```
*(Plan A fix-wave ruling: sealers take/return only their payload; the core adds and checks the
`NVPQ1`|name header with `seal.SealSeed`/`seal.UnsealSeed`. Anything a sealer binds (machine ID,
key handle) is fixed at construction; there is no AAD parameter.)*
(Plan ruling: no `Storage` interface — apps clone into app-private directories, so the core uses the real filesystem.) gomobile restrictions → the mobile-facing API (`pkg/mobile`) uses only strings, `[]byte`, simple
structs and these interfaces (implemented in Kotlin/Swift).

Git for apps: `go-git` (pure Go) with HTTPS + GitHub token; clone into app-private storage; pull
(rebase-like: fetch + fast-forward or fail with "sync conflict"), commit, push. The CLI keeps
`internal/git` (exec).

### 7.4 CLI additions

- `nvolt machine init --key-type p256 --secure-enclave` (macOS). **Tested 2026-12-04 on the Mac:** CryptoKit
  `SecureEnclave.P256.KeyAgreement.PrivateKey()` works from an unsigned `swiftc` binary; its
  `dataRepresentation` (284-byte opaque blob, only usable by this Mac's Secure Enclave) is stored at
  `~/.nvolt/se/<machine-id>.key`; ECDH verified. No keychain or entitlement needed for lock 1.
  CryptoKit is Swift-only → a small Swift helper (`nvolt-se`, built with `swiftc`, called by nvolt over
  stdin/stdout, or a Swift static lib via cgo — builder's choice)
- `nvolt machine upgrade` — create ML-KEM key + seal with the machine's sealer, publish `pq` block
- grant / push / sync write **v2** for machines with `pq`; v1 otherwise unless `min_scheme=hybrid` (then refuse, clear error)
- `nvolt rotate -p <project> [-e env]` — new master key, re-encrypt all secrets, wrap per policy
- `nvolt vault policy --min-scheme hybrid`
- `nvolt status` shows per machine/env: v1 / v2, and warns about v1 wraps when policy is hybrid

### 7.5 Apps

Shared flow: **Repos** (add by GitHub URL; org vault repo or project repo with `.nvolt/`) →
**Projects** → **Environments** → **Keys** (names only) → reveal (biometric) / edit / add / delete →
sync. **Join**: create P-256 key in hardware + ML-KEM sealed seed → push `machines/<id>.json` →
show "ask another machine to grant `<id>`". **Grant** screen: pick machine → wrap per policy.
GitHub auth: fine-grained token pasted once (device-flow optional later), stored in Keystore/Keychain.
Unwrapped master keys kept in memory only, cleared on background/lock.

- **Android** (`mobile/android`): Kotlin + Compose, minSdk 33, StrongBox for EC (PURPOSE_AGREE_KEY) and AES;
  `BiometricPrompt`; build with Android cmdline tools on the Mac; install via `adb` (Wi-Fi debugging).
- **iOS** (`mobile/ios`): SwiftUI, iOS 18+ (26 SDK), CryptoKit `SecureEnclave.P256.KeyAgreement`, Keychain;
  build unsigned `.ipa` with `xcodebuild` (CODE_SIGNING_ALLOWED=NO) on the Mac; Sideloadly signs/installs
  with the free Apple ID and refreshes every 7 days. Avoid entitlements a free account lacks (no NFC, no App Groups).

## 8. Execution plan shape (for writing-plans)

Runs on the Mac mini in tmux (`nvolt run -p macmini-claude -- claude`), branch `feat/hybrid-mobile`
of `vanlid/nvolt-pkcs11`, PR at the end (never merged by Claude).

1. **Foundation (sequential):** `pkg/core` extraction (no behaviour change, existing tests green),
   v2 format + P-256 + ML-KEM + KEK + policy + vectors, software Sealer.
2. **Parallel tracks (own worktrees):**
   a. macOS: Secure Enclave P-256 + Keychain sealer + `machine init --key-type p256`, tested live on the Mac
   b. CLI commands: `machine upgrade`, v2 grant, `rotate`, `vault policy`, `status`
   c. TPM + FIDO2 sealers (Windows/Linux builds compile in CI; live test = user checklist)
   d. `pkg/mobile` + gomobile bind + Android app
   e. iOS app (after d's `pkg/mobile` API is fixed)
3. **User checklist at the end:** TPM PIN/AES-256 check on PC, YubiKey touch+PIN (FIDO2 credential),
   Pixel install + fingerprint, iPhone Sideloadly install + Face ID, end-to-end: phone joins →
   PC grants → phone decrypts a test project.

Testing uses a **throwaway test vault repo** (e.g. private `vanlid/nvolt-test-vault`), never `vanlid/secrets`.

## 9. Left to the builder

Exact package names, CLI flag spelling, app UI layout details, go-git auth plumbing, how the
TPM sealer is reached from wolfPKCS11 (spike decides between AES object vs TPM2 seal), Android
min details (StrongBox ECDH availability check with a clear error when absent).
