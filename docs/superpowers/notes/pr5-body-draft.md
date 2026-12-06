## pqvolt (hybrid PQ machine keys, key types, PIN hardening, Android/iOS apps) — v1.0.25.2

**Draft — not for merge.** rc1 is released (v1.0.25.2-rc1). The branch is at rc2-prep state: rc2 is prepared but NOT cut; the single full test (`docs/superpowers/notes/rc2-full-test.md`) on the real hardware comes first. Draft release text: `docs/superpowers/notes/rc2-release-notes-draft.md`.

### What the branch holds (rc2 prep)
- **pqvolt** rename (CLI `pqvolt` + `nvolt` alias; apps `dev.vanlid.pqvolt`). Vault layout, `NVOLT_*`, crypto labels and keychain/keystore names stay pinned by `internal/compat`; `scripts/check-user-facing-names.sh` guards the user-facing text.
- **Key types and schemes**: rsa 2048-4096, p256, p384, p521, x25519; ML-KEM is optional per key type, the vault policy decides (`classical-v1` wrap without ML-KEM in v1 vaults). SSH keys as machine identity, OpenSSH import, `pkcs11 generate --key-type`, readable `pkcs11 list`.
- **Sealed ML-KEM seed in the vault**, per-sealer defaults; recover a lost `~/.nvolt` on the same hardware.
- **TPM**: thread-affinity fix (all module calls on one locked OS thread, swtpm CI job), wolfPKCS11 2.2.0 / wolfTPM 4.2.0 / wolfSSL 5.9.4 with a one-time automatic token-store backup.
- **PIN/KDF hardening (items 24)**: the built-in TPM token key is TPM-sealed with the PIN as authorization (TPM checks the PIN and counts failures); PBKDF2 600000 for builds without it. Existing TPM tokens migrate at the first rc2 login: backup first, optional new PIN, hybrid post-quantum key rotation where needed, history-limit and old-copy warnings, no downgrade (older binaries cannot use the migrated token). Protection level per token in `pkcs11 list` and `status`; `pqvolt pkcs11 set-pin`.
- **`pqvolt machine forget`** (item 26): removes this computer's copy of a machine identity (never PIV slots, SSH key files or FIDO2 credentials); `--retired` after a rebind.
- **fido2 on macOS/Linux (item 29)**: the sealer works through libfido2 (must be installed), same request as Windows; cross vectors pinned.
- **Fail closed (item 25)**: hybrid-required wraps refuse v1/classical, staged multi-wrap writes, `machine rm --force`, `sync --auto-grant` rollback, release job gates on assets and attestations.
- **CI runs what we ship (items 27, 27 I)**: every runnable release asset is smoke-tested on its native runner and the release is gated on it; native Windows/macOS/arm64 test jobs, app emulator/simulator tests, job selection by changed files, govulncheck, eol-watch, attestations, `deploy/signer`.
- **Apps**: name field, QR onboarding (`pqvolt mobile link`), revocation + rotation-pending, access-aware Grant screen, About/License, native iPad, UI texts say pqvolt.
- **Docs**: `SECURITY.md` (private vulnerability reporting, scope, known limits).

### Known limits
- Real-hardware paths are verified only by the rc2 full test: real TPM (fTPM, Hyper-V vTPM) incl. the PIN migration, YubiKey, libfido2 device calls and Windows/Mac fido2 cross-open, Secure Enclave, StrongBox, Face ID/camera. Unit, SoftHSM, swtpm and emulator/simulator tests pass.
- GitHub-only checks (Windows arm64, Linux arm64, macOS Intel smoke, gate behaviour on real events) are validated by the run before the cut.
- Old copies of a TPM token store and vault git history before a rotation keep the old protection; a new PIN does not change that.
- fido2 on macOS/Linux needs libfido2, one key with a FIDO2 PIN and a terminal; no fido2 in the static no-pkcs11 Linux binary.
- No sealer on a TPM without AES-GCM (stays v1 or uses another sealer); 64-character token store path limit; old nvolt binaries cannot be forced to refuse every write.

### Needs the user
`rc2-full-test.md` (single full test), `rc2-release-notes-draft.md`, rulings in `2026-12-rulings-and-ledger.md`. Cutting rc2 (tag) is not done.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
