# pqvolt v1.0.25.2-rc2 release notes (draft)

Draft for the GitHub release text of `v1.0.25.2-rc2` (pre-release). Not released. Items marked
**(verified only by the rc2 full test)** have passed the unit, SoftHSM and swtpm suites but not yet run on the
real hardware named; `docs/superpowers/notes/rc2-full-test.md` is that test. Update the marks once it has run.

## Summary

rc2 is the second release candidate of fork build 2 on upstream nvolt 1.0.25. It renames the fork's product to
**pqvolt** (the `nvolt` command keeps working), adds every key type the hardware allows (RSA 2048-4096, P-256,
P-384, P-521, X25519), lets SSH keys serve as the machine identity, can keep the sealed ML-KEM seed in the vault,
adds revocation with a single key rotation, fixes the intermittent TPM failures, moves the TPM module to
wolfPKCS11 2.2, hardens the token PIN (the TPM checks it; existing TPM tokens are migrated with a backup),
shows a protection level per token, adds `pqvolt pkcs11 set-pin` and `pqvolt machine forget`, brings the FIDO2
sealer to macOS and Linux (libfido2), makes every release asset pass a runtime smoke test before it is published,
adds a security policy (`SECURITY.md`), and ships new pqvolt Android and iOS apps (QR onboarding, access-aware
grant screen, revoke, native iPad).

Vault format: unchanged for existing machines. New key types and the classical-only wrap are additive and fail
closed in older builds (see "Upgrade notes").

## The pqvolt name

- The CLI is now `pqvolt` ("pqvolt, based on nvolt by iluxav"). `nvolt` stays as an alias: `install.sh` installs
  `pqvolt` plus an `nvolt` symlink (replacing an older `nvolt` binary in the same directory); on Windows the
  release carries identical copies `nvolt-windows-amd64.exe` / `nvolt-windows-arm64.exe`, and install.sh under
  Git Bash installs `pqvolt.exe` plus a copied `nvolt.exe`. Help text, prompts, errors and hints (also the
  shared-core messages the apps show, e.g. "needs `pqvolt machine upgrade`") say pqvolt; the YubiKey runbook and
  build docs use `pqvolt` commands.
- Unchanged, so existing vaults, homes, sealed seeds and colleagues on upstream nvolt keep working: `.nvolt/`,
  `~/.nvolt`, `NVOLT_*` variables (`PQVOLT_*` is accepted too and wins when both are set), `policy.json`,
  `machines/!requires-nvolt-hybrid.json`, all crypto labels (`nvolt/wrap/v2` …), keychain/Keystore/PKCS#11 names
  (`nvolt-pq-<id>`, `nvolt-se-<id>`, `nvolt-seal-<id>`, `nvolt-pq-seal-<id>`), FIDO2 RP ID `nvolt.local`, the
  `nvolt://add?` QR link scheme, the Go module path.
- Release tag scheme unchanged (`v1.0.25.2-rc2`; finals keep `-p11`).
- The Secure Enclave helper is `pqvolt-se` (`make pqvolt-se`); an installed rc1 `nvolt-se` still works.

## Release assets

| Asset | What |
|---|---|
| `pqvolt-linux-{amd64,arm64}` | default Linux build: PKCS#11 + built-in TPM module (wolfPKCS11 2.2), cgo-free |
| `pqvolt-linux-{amd64,arm64}-tpm-static` | fully static, TPM stack linked in (no module file at all) |
| `pqvolt-linux-{amd64,arm64}-no-pkcs11-static` | static, software keys only (no fido2 sealer: it cannot load libraries) |
| `pqvolt-darwin-{amd64,arm64}` | macOS, PKCS#11 (OpenSC/YubiKey); Secure Enclave needs `pqvolt-se` built from source |
| `pqvolt-windows-{amd64,arm64}.exe` | Windows: PKCS#11 + built-in TPM module, TPM and FIDO2 sealers |
| `nvolt-windows-{amd64,arm64}.exe` | byte-identical copies of the two above, for scripts that call `nvolt` |
| `wolfpkcs11-tpm-*.dll/.so`, `wolfpkcs11-NOTICE.txt` | the TPM modules (also embedded in the binaries) and their notice |
| `pqvolt-android-unsigned.apk` | Android app as built by CI, **unsigned** (attested) |
| `pqvolt-android.apk` | the same APK **signed** with the release key (cert SHA-256 `c5b2c963…9ff65a`); added to the release by the pqvolt-signer service a few minutes after publishing, together with its `SHA256SUMS` line |
| `pqvolt-ios.ipa` | iOS/iPadOS app, **unsigned**: install with Sideloadly (it signs with your Apple ID) |
| `install.sh`, `SHA256SUMS` | installer (installs `pqvolt` + the `nvolt` alias) and checksums |

The asset names changed from `nvolt-*` to `pqvolt-*`. Install the signed APK, not the unsigned one (Android
refuses unsigned APKs). Build provenance: every `pqvolt-*` CLI binary and both app files carry a GitHub artifact
attestation, e.g. `gh attestation verify pqvolt-linux-amd64 -R vanlid/nvolt-pkcs11`.

Smoke-tested before publishing: each runnable CLI binary and TPM module is run on its native runner (Linux amd64 and
arm64, macOS arm64 and Intel, Windows amd64 and arm64) by `scripts/smoke-release.sh`: version, loading the embedded
module (a clean error or a token listing; a crash or hang fails), and a software plus hybrid round trip in a
throwaway local vault; on a runner with a TPM, also a TPM round trip. The release job checks that every published
file has a passing record for the very bytes published. **(Runs on GitHub only; the first full run on the
Windows arm64, Linux arm64 and macOS Intel runners is part of the rc2 cut. No real TPM, YubiKey or device is
involved: those stay in the rc2 full test.)**

Release assets are gated: the release job fails (nothing is published) unless all six PKCS#11 CLI binaries and
the four TPM modules exist, every `pqvolt-*` file has its attestation, and every runnable asset passed the smoke
test below on its own runner.

## What's new

### Key types and schemes

pqvolt uses the key that is already there and picks the scheme from its type; it never regenerates or replaces a
key and never asks you to change formats. Anything the hardware cannot do is refused with the reason.

| Key | Scheme | File key | TPM (wolfPKCS11 2.2) | YubiKey / OpenSC PIV | Secure Enclave | Android |
|---|---|---|---|---|---|---|
| RSA 2048 / 3072 / 4096 | `rsa-oaep-sha256` | yes (up to 8192) | yes (4096 if the TPM supports it) | yes | - | - |
| EC P-256 | `p256-ecdh` | yes | yes (default for new keys) | yes | yes (only) | yes (StrongBox, only) |
| EC P-384 | `p384-ecdh` (new) | yes | yes | yes | - | - |
| EC P-521 | `p521-ecdh` (new) | yes | no (not a TPM PC Client curve) | no (not a PIV curve) | - | - |
| X25519 (from ssh-ed25519) | `x25519` (new) | yes | no | no | - | - |

- TPM P-256/P-384 and YubiKey P-256/P-384 keys use ECDH on the device (`CKM_ECDH1_DERIVE`); the derived secret is
  read once and the derived object destroyed on every path. **(TPM P-256/P-384 and YubiKey P-256: verified only by
  the rc2 full test; swtpm and SoftHSM pass.)**
- `pqvolt pkcs11 generate --key-type rsa2048|rsa3072|rsa4096|p256|p384|p521` works only on an **empty** token and
  never on a PIV card (YubiKey keys are made with ykman). Default for new keys: EC P-256 where the token does ECDH
  (the built-in TPM), RSA-2048 elsewhere. Existing RSA machines are unchanged; nothing is re-keyed.
- `pqvolt pkcs11 list` is readable now: one heading per module ("Module: built-in TPM (wolfPKCS11)" with TPM
  manufacturer/firmware, "Module: OpenSC (YubiKey, smart cards)" with the full path), tokens indented below, each
  key with type/size and "usable by pqvolt: yes (scheme)" or "no (reason)", and a marker on the token/key this
  machine uses. Hints only for the module they apply to; the ykman hint warns that it replaces the slot and never
  names 9d when 9d holds a key. For YubiKey retired slots 82-95 it explains the PIV Key History object (OpenSC lists
  those slots only when it exists) and how to add it; pqvolt never writes it.
- `machine init --pkcs11` creates an identity from a token key (RSA or EC) without touching a vault.

### ML-KEM is optional per key type: the vault policy decides

- Policy `v1` (default): each machine is wrapped the way it can be. With an ML-KEM key: hybrid (`hybrid-v1`).
  Without one: RSA keeps the upstream v1 wrap (upstream-compatible); P-256/384/521 and X25519 get a new
  **classical-only** wrap (`classical-v1`, own HKDF label `nvolt/wrap/classical-v1`). So a YubiKey or TPM machine
  with only an EC key can join and be granted in a v1 vault with no ML-KEM key and no local file.
- Policy `hybrid`: every wrap must be hybrid; granting, pushing or syncing for a machine without ML-KEM is refused
  ("needs `pqvolt machine upgrade` (vault policy: hybrid)"), and `vault policy --min-scheme hybrid` is refused
  while such a machine has access.
- `pqvolt machine upgrade` now works for RSA, EC token and SSH key-file machines of every key type.

### SSH keys as the machine identity

- `pqvolt machine init --privkey ~/.ssh/id_ed25519` (also `ssh-rsa` 2048-8192, `ecdsa-sha2-nistp256/384/521`): the
  SSH key becomes the machine key, **referenced by path, never copied, moved or changed**; the same key is then
  used for SSH and the vault. ssh-ed25519 becomes X25519 (the age-style conversion). `rebind --software --privkey`
  re-points a moved key file.
- `pqvolt pkcs11 import --privkey` also takes OpenSSH keys (ssh-rsa, ecdsa P-256/P-384) and puts a copy onto a
  token; the file stays untouched. ssh-ed25519 cannot go onto a token (use it as a file identity).
- Passphrase-protected keys ask like ssh (hidden, 3 attempts, once per command). `NVOLT_SSH_KEY_PASSPHRASE` is for
  CI only: ignored at a terminal, removed once read, and `pqvolt run` never passes it (or `NVOLT_PKCS11_PIN`) to the
  command it starts. FIDO2 SSH keys (`sk-*`) are refused (sign-only; use `--sealer fido2`).
- A key-file machine leaves `~/.nvolt/private_key.pem` as a directory with a README so that older nvolt builds
  stop instead of creating a second identity.

### Sealed ML-KEM seed in the vault

- `pqvolt machine upgrade` can publish the **sealed** seed (never the seed) as `pq.sealed_seed` in
  `machines/<id>.json`, bound to the machine ID and ML-KEM key fingerprint (a swapped or edited copy fails).
  Upstream nvolt and older pqvolt ignore the field.
- Default on for the FIDO2 (YubiKey) sealer; opt-in with `--publish-sealed` for the TPM and software sealers;
  `--publish-sealed=false` removes it. Not available for the keychain / Secure Enclave (the seed stays in the
  login keychain) and not used by the Android app (its StrongBox key works only on that phone).
- `join`/`init` on a fresh home with the same key (a YubiKey on another computer, or a lost `~/.nvolt` while the
  TPM/key still exists) finds the machine by its public key, checks and unseals the vault copy (FIDO2: PIN +
  touch), and adds no second machine. Adopting an identity from a cwd-local `./.nvolt` needs `--adopt-identity` or
  a yes at the prompt. **(FIDO2 and TPM paths: verified only by the rc2 full test; the TPM path passes on swtpm.)**

### Revocation

- `pqvolt machine rm <id> [<id>...]` removes several machines and their wraps in every environment, then rotates
  each affected environment once (everything computed first; one commit and push; nothing written on failure).
- `--no-rotate` removes without rotating and records "rotation pending" (`<project>/.rotation-pending.json`, ignored
  by upstream), shown by `pqvolt status` and the apps until `pqvolt rotate` clears it.
- The apps can revoke selected machines from an environment, with or without rotation (one biometric prompt).
- `pqvolt machine forget <id>` deletes this computer's copy of a machine identity's keys (TPM/SoftHSM token key and
  sealing keys, keychain item, Secure Enclave key, sealed seed, pqvolt's own `private_key.pem`, machine-info for
  this computer's identity), like forget/leave in the apps. YubiKey/PIV slots, `--privkey` SSH key files and FIDO2
  credentials are never touched. Refused while the machine is still in `./.nvolt` or an org vault (unless
  `--force`); lists what it deletes and asks (`--yes` for scripts). `--retired` deletes only what the current
  identity no longer uses; `rebind`, `machine upgrade --rotate-pq` and `machine rm` offer it (never automatic).
  `rebind --pkcs11` no longer prints `rm ~/.nvolt/private_key.pem`. **(TPM path: swtpm and SoftHSM only; the real
  TPM, YubiKey and keychain steps are in the rc2 full test, item 26.)**

### TPM

- Fixed the intermittent TPM failures (`CKR_ENCRYPTED_DATA_INVALID`, `CKR_FUNCTION_FAILED`, `CKR_DEVICE_ERROR`):
  our bug, not the TPM. The module keeps its TPM context per OS thread, and Go moved calls between threads; every
  PKCS#11 call now runs on one locked thread per module. Measured on the PC's AMD fTPM: 0/60 failures (rc1: 6/60);
  the Hyper-V vTPM showed the same bug in rc1. **(Hyper-V vTPM with the rc2 build: verified only by the rc2 full
  test.)**
- The TPM sealer error for a PKCS#11 machine no longer suggests `--sealer software` (such a machine has no
  `private_key.pem`); it says the machine stays v1 or to use a YubiKey or another machine.

### PIN and protection levels (item 24)

- **TPM token: PIN checked by the TPM.** The built-in TPM module now keeps the token's storage key as a TPM-sealed
  object whose authorization is the PIN (item 24 B). The TPM checks the PIN and counts wrong PINs toward its
  dictionary-attack lockout; a copy of the token files no longer allows offline PIN guessing and does not open on
  another computer, even with the PIN. The PIN is proven to the TPM through an encrypted policy session (an HMAC,
  never the PIN itself), so it does not cross the bus to a discrete TPM in cleartext. The lockout is TPM-wide: many wrong PINs can also delay other TPM-PIN users
  on that PC (e.g. Windows Hello) until the TPM's recovery time passes. Logins are fast again. Builds without the
  TPM-sealed key (none shipped) use PBKDF2-HMAC-SHA256, 600000 iterations, salted with the token seed (item 24 A).
- **Existing TPM tokens (p11 / rc1) are migrated** at the first rc2 command that logs in (item 24 C):
  - First a copy of the store: `~/.nvolt/pkcs11.backup-pre-tpmseal-<date>` (Windows: `%USERPROFILE%\.nvolt\pkcs11.backup-pre-tpmseal-<date>`).
    Then the store is re-keyed into the TPM-sealed scheme and one line says so. A wrong PIN changes nothing.
  - PIN: with `pin_mode prompt` pqvolt asks "Choose a new token PIN (Enter = keep the current one)"; `env` and
    `none` never ask and keep the PIN (`--new-pin` / `--keep-pin` for scripts). Change it any time with the new
    `pqvolt pkcs11 set-pin`. **A new PIN is recommended**: copies of the token store taken before the migration
    (Windows File History, OneDrive or other backups of the user folder, disk images) keep the old, weak
    protection forever (rc1 Windows: unsalted SHA-256 of the PIN).
    What a new PIN does NOT do: an old copy of the token store still opens with the OLD PIN on the same computer
    (same TPM), and that copy holds the same TPM machine key (RSA/EC; the migration does not change it) and, on a
    hybrid machine whose post-quantum key was not rotated, the same AES sealing key, so on that computer it still
    opens the current wraps. Only a new machine key (`pqvolt rebind`) plus `pqvolt machine upgrade --rotate-pq` and
    `pqvolt rotate` of the environments take that away; delete old copies of `~/.nvolt` where you can.
  - The backup has that old protection too, so it is deleted after the first successful vault decrypt with the
    migrated token (one line). `--keep-backup` or `NVOLT_KEEP_TOKEN_BACKUP=1` keep it. On an SSD a deleted folder
    is not guaranteed to be erased physically.
  - **Older pqvolt/nvolt binaries cannot use the migrated token** (they would need the backup).
  - **Hybrid machines** (only possible with the rc1 pre-release): when the post-quantum seed is sealed on the TPM
    token, the migration also rotates the post-quantum key: a new sealing key on the token and a new ML-KEM key,
    published (key, fingerprint, sealed seed) in `./.nvolt` and the org vaults under `~/.nvolt/orgs/`, with this
    machine's own wraps rewrapped; the old sealing key is destroyed afterwards. `pin_mode prompt` asks first;
    `env`/`none` need `--rotate-pq` (else a note; `pqvolt machine upgrade --rotate-pq` later). Vaults outside the
    current directory and the org vaults keep the old key: this machine needs a re-grant there
    (`pqvolt machine upgrade --republish-pq` in that vault, then `pqvolt machine grant <id> -e <env>` from a machine
    with access); pqvolt says so with an error naming the machine. Honest limit: wraps in vault git history from
    before the migration still open with the old key, so secrets that existed then stay readable to someone holding
    an old copy of the token store and the old PIN; `pqvolt rotate` of those environments protects future values.
  - The marker that says a store is migrated is for correctness only (pqvolt never runs the old PIN check on a
    migrated store); it is not a security boundary: restoring an old copy only exposes what that copy already
    exposed.
- **tpm2-pkcs11 (Linux)** is now tested as an alternative TPM module (CI on swtpm behind tpm2-abrmd): "TPM-bound, PIN
  checked by TPM", RSA keys only (no AES-GCM, no ECDH, so no tpm sealer: such a machine stays v1 unless it has another
  sealer). `TPM2_PKCS11_LOG_LEVEL=0` silences its log lines.
- **Protection level per token**, shown by `pqvolt pkcs11 list` ("Protection: ...") and `pqvolt status`
  ("Protection:" for this machine's PKCS#11 key):
  - "PIN in hardware": smart card, YubiKey, HSM (the device checks the PIN and locks itself).
  - "TPM-bound, PIN checked by TPM": the built-in TPM module (rc2) and tpm2-pkcs11: the TPM enforces the PIN.
  - "TPM-bound key, PIN in software": a wolfPKCS11 TPM token whose PIN is still checked in software (a p11/rc1
    store not migrated yet, or another wolfPKCS11 build): someone with a copy of the token files can guess the PIN
    offline; software objects on the token (the AES key that seals the ML-KEM seed) depend on the PIN alone.
  - "software token": SoftHSM and other tokens that do not report a hardware slot.
  Per key, `pkcs11 list` says "key: made on the token" or "key: existed outside the token (imported)"
  (`pkcs11 import`, SSH keys), and warns when a private key is not CKA_SENSITIVE or is extractable.

- **`pqvolt pkcs11 set-pin`** changes the token PIN (TPM: re-keys the TPM-sealed storage key; other tokens: the
  token's own PIN change). **(Real TPM and YubiKey: verified only by the rc2 full test; swtpm and SoftHSM pass.)**

- **Sealer by capability:** `pqvolt machine upgrade` (auto sealer) checks whether the token can hold AES-GCM keys.
  PIV/OpenPGP cards cannot; pqvolt then uses fido2 (Windows, or macOS/Linux with libfido2 and a connected key) or,
  for a machine with an SSH key file, the software sealer, and says so in one line, instead of failing after the
  fact. An explicit `--sealer` is used as given.

- **Robustness on PKCS#11 tokens:** keys that need the PIN for every use (CKA_ALWAYS_AUTHENTICATE, e.g. YubiKey PIV
  slot 9C) now work (pqvolt repeats the PIN per operation; with `pin_mode none` it says why it cannot); a token
  pulled mid-run gives "the token was removed ... reconnect it and run the command again"; two connected tokens
  with the same label are refused instead of silently using the first one; a module that marks the ECDH result
  sensitive gets an error naming the module and its setting.

- **`pin_mode none` is allowed and explained:** init, rebind and upgrade print one line saying what no PIN means on
  that token. The built-in TPM token is now set up with an empty PIN (an empty TPM authorization): "bound to this
  machine: protects against copying, not against someone using it", and its keys persist (before rc2 a token
  without a PIN was never initialized and lost objects on reload).
- **YubiKey owners:** change the factory PIN, PUK and management key (`ykman piv access change-pin`,
  `ykman piv access change-puk`, `ykman piv access change-management-key --generate --protect`). That is the device
  owner's job; pqvolt never checks or changes them.

### FIDO2 sealer on macOS and Linux (item 29)

- The fido2 sealer (YubiKey FIDO2 hmac-secret) now also works on macOS and Linux through Yubico's **libfido2**,
  loaded at runtime (not bundled: **install it first**: `brew install libfido2` on macOS, `apt install libfido2-1`
  on Debian/Ubuntu, which also ships the udev rules). `LIBFIDO2_PATH` (absolute path) overrides the search. It uses
  the same request as the Windows path (RP ID `nvolt.local`, same salt derivation), so a seed sealed on one OS is
  meant to open on the others; a YubiKey PIV machine on Mac/Linux can now publish and open a fido2 sealed seed.
- Exactly one FIDO2 key must be connected; the FIDO2 PIN is typed at the terminal (never from an environment
  variable) and a key without a FIDO2 PIN is refused (`ykman fido access change-pin`). `--sealer auto` picks fido2
  on macOS/Linux only when libfido2 loads, stdin is a terminal and one key with a PIN is connected; otherwise it
  says why and falls back as before. The static `-no-pkcs11-static` Linux binary has no fido2 sealer.
- Byte compatibility with Windows is pinned by fixed cross vectors over a fake authenticator, and the device logic
  is tested against that fake. **(Every real libfido2 device call, the real Windows-to-Mac and Mac-to-Windows
  open, macOS HID permissions and Linux udev: verified only by the rc2 full test, "Item 29".)**

### Fail-closed hardening (item 25)

- `Unwrap` refuses a v1 or classical-only wrap where the vault requires hybrid (policy `hybrid`, or a hybrid-marker
  vault and a post-quantum machine); `machine upgrade` rewraps the machine's own wraps as hybrid, which is the fix
  the error names.
- Wrapping for several machines (grant, push, sync, rewrap) is staged: every wrap is computed first and written
  together; on an I/O error the old set is restored. `sync --auto-grant` leaves nothing behind when the push is
  rejected. `machine rm --force` retires the last holders of an environment (not rotated); without it the removal
  is refused.

### wolfPKCS11 2.2 token format

The built-in TPM module (Windows and Linux `pqvolt` builds with the TPM module, and the
`tpm-static` Linux build) moves from wolfPKCS11 2.1.0 to 2.2.0 (with wolfTPM 4.2.0 and wolfSSL
5.9.4). wolfPKCS11 2.2 rewrites the TPM token store in a format 2.1 cannot read (the sealing key
`nvolt-pq-seal-<machine id>` included), so after the first rc2 command on a TPM machine, rc1 and
older binaries can no longer use that token.

Before the first rc2 command that opens the built-in TPM module on a token store written by an
older build, pqvolt copies the store folder (`<config>/pkcs11`, i.e. `%USERPROFILE%\.nvolt\pkcs11`
on Windows and `~/.nvolt/pkcs11` on Linux, or under `NVOLT_CONFIG`/`PQVOLT_CONFIG` when set) to
`<config>/pkcs11.backup-wolfpkcs11-2.1-<YYYYMMDD>` (a numeric suffix is added if that folder
exists; an existing folder is never overwritten) and prints exactly one line:

    Backed up your TPM token store to <path>. wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder).

This happens once (`<config>/pkcs11.backup-done` records it). If the copy fails, pqvolt does not
open the TPM token and says why; nothing is converted. To go back to an older binary, restore the
backup folder as `<config>/pkcs11`. Fresh token stores (first use with rc2) need no backup.
YubiKey and other external PKCS#11 modules (OpenSC) are not affected.

wolfPKCS11 2.2 also limits the token store path: pqvolt refuses to open the built-in TPM module
when the store path is longer than 64 characters, because 2.2 would silently fail to save key
changes there. Keep `NVOLT_CONFIG` (or `WOLFPKCS11_TOKEN_PATH`) short.

**(Windows backup and the 2.2 DLL: verified only by the rc2 full test; the one-way rewrite and the backup are
proven on swtpm with the 2.1 and 2.2 modules.)**

### Apps (Android and iOS)

- New apps **pqvolt** (`dev.vanlid.pqvolt`, own new icon), version 1.0.25.2 (1002503). They are new apps next to
  the old nvolt ones (see "Upgrade notes").
- Join screen with an editable **machine name** (prefilled from the repo's common prefix, else `m-<device>`; the
  ID follows the CLI rule `<name>-<7 chars of the fingerprint>`). iOS uses the device model (`iphone`/`ipad`) as
  device word and hostname.
- **QR onboarding:** `pqvolt mobile link --repo <org/repo> [--with-token]` prints a QR code; the apps' **Scan QR**
  adds the repo (and optionally stores a GitHub token, read from `NVOLT_GITHUB_TOKEN` or a hidden prompt, never
  from the command line) after a confirmation. No Google Play services / ML Kit on Android.
- Sync tells what happened: "Updated: N new change(s) (latest: …)", "Already up to date", plus "N local change(s)
  not pushed".
- Access-aware grant screen: per machine whether it already has access and with which wrap (v1 / hybrid v2 /
  classical); machines without access first, refusals with the reason, **Re-wrap as v2** for v1 wraps of machines
  that have ML-KEM. The apps can grant to every scheme (RSA, P-256/384/521, X25519), even though phones hold P-256.
- Revoke selected machines (with or without rotation) and a "Rotation pending" banner.
- Android: lock state + **Lock** button on the keys screen, **Push now** in the "not pushed yet" message.
  iOS: visible **Add secret** button; Join refuses up front on a device without Face ID/Touch ID (nothing created
  or pushed); native iPad app (all orientations, readable width, Split View).
- Settings > About: "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.", the project link and the full license.
- **(StrongBox, Face ID/Touch ID, camera/QR, iPad layout on a real iPad: verified only by the rc2 full test.)**

### Security automation

- `govulncheck` on every push/PR (stdlib + modules, with and without `-tags pkcs11`, and the gomobile tree) and
  weekly; a weekly finding opens or updates one GitHub issue labelled `security`.
- `eol-watch` (weekly): alerts when a build toolchain cycle (Go, Gradle, Kotlin, the CI Ubuntu image) is end of life
  or within 90 days of it, or misses a patch release; latest-only components (AGP, AndroidX, Go modules) only when
  far behind. Kotlin moved from the end-of-life 2.2.20 to 2.4.21, Gradle to 8.14.8.
- Dependabot security alerts and security-fix PRs only (no version-bump PRs). wolfSSL/wolfTPM/wolfPKCS11 bump PRs
  are marked "Security-relevant" and quote the release's CVE list when it has one.
- GitHub artifact attestations for the CLI binaries and both app files; all workflow actions pinned to commit SHAs;
  CI now also builds and unit-tests both apps, runs them on an Android emulator and iOS simulators (iPhone and
  iPad), and runs native Windows (amd64/arm64), macOS and Linux arm64 test jobs. Draft-PR runs pick jobs by what
  changed; the full set runs on ready PRs, tags and manual dispatch.
- New `SECURITY.md`: private vulnerability reporting through GitHub, supported versions, scope, what goes to
  upstream nvolt or wolf, and the documented known limits. The README points to it.

## Upgrade notes

- **Phones: install the new apps and rejoin once.** The app IDs changed (`dev.vanlid.pqvolt`), so the new apps
  cannot see the old apps' keys. Uninstall the old **nvolt** (Android) / delete the old **Nvolt** (iOS) app, install
  pqvolt, add the repo and Join again, have a machine with access grant the new ID, and remove the old phone
  machine from each vault: `pqvolt machine rm <old phone id>` (it rotates the affected environments once).
- **TPM machines:** the first rc2 command backs up and rewrites the token store (above); rc1 cannot use it
  afterwards unless you restore the backup.
- **Every writer of a vault needs a current build before new key types join.** Older builds fail closed: they stop
  with an error and write nothing when a vault holds a P-384/P-521/X25519 machine, a classical-only wrap or an EC
  machine without ML-KEM (rc1: "unknown key_type", "unsupported scheme classical-v1", "needs nvolt machine upgrade
  …"), and pre-hybrid builds stop on `machines/!requires-nvolt-hybrid.json`. **(rc1 against a live vault: verified
  only by the rc2 full test; checked locally on the Mac.)**
- Existing RSA machines, wraps and sealed seeds need nothing.
- Vaults shared with colleagues on upstream nvolt: keep them RSA-only and v1 (no ML-KEM, EC or X25519 machines).

## Known limits

- **Old copies of a TPM token store** (File History, OneDrive, disk images, the migration backup until it is
  deleted) keep the old, weak PIN protection and, on the same computer, still open with the old PIN; a new PIN
  does not change that (see "PIN and protection levels"). Wraps in vault git history from before a key rotation
  stay readable to whoever held the old key.
- **TPM lockout is TPM-wide:** many wrong PINs can delay other TPM-PIN users on the PC (e.g. Windows Hello).
- **Token protection depends on the module:** only "PIN in hardware" and "TPM-bound, PIN checked by TPM" stop offline
  PIN guessing; SoftHSM and other software tokens do not (`pqvolt pkcs11 list` shows the level).
- **No TPM2 sealed-object fallback:** a TPM without AES-GCM on its PKCS#11 token cannot use the TPM sealer (TPM2
  seal is not built); such a machine stays v1 or uses a YubiKey (fido2) or another machine.
- **64-character token store path** for the built-in TPM module (wolfPKCS11 2.2); longer paths are refused.
- **Old nvolt binaries** cannot be made to refuse every write: an old `machine grant` of an RSA machine that has no
  wrap yet can still write a v1 wrap (`pqvolt status` reports it). Upstream nvolt rotating an environment does not
  clear a "rotation pending" entry (the next `pqvolt rotate` does).
- The FIDO2 sealer on macOS/Linux needs libfido2 installed, one connected key with a FIDO2 PIN, and a terminal for
  the PIN; whoever can replace the libfido2 library can read the hmac-secret output (as with PKCS#11 modules).
  The static no-pkcs11 Linux binary has none. Windows is unchanged (WebAuthn dialog).
- The release smoke test cannot show a real TPM, YubiKey, Secure Enclave or StrongBox working; hardware items stay
  marked until the rc2 full test has run on the real devices.
- A Secure Enclave machine whose keychain seed is lost cannot recover it (re-initialise and get granted again).
- YubiKey/PIV: no X25519/Ed25519, no P-521; pqvolt never generates or imports on a PIV card. `machine add --pkcs11`
  (registering someone else's token key) is RSA-only.
- The `pqvolt-se` helper is not a release asset (build it with `make pqvolt-se`).
- The Android themed (monochrome) icon has no bolt outline.
- The signed APK appears a few minutes after the release (the signer service is woken by an ntfy trigger from the release workflow, no polling; daily fallback; topics and setup in `deploy/signer/README.md`).
- Report vulnerabilities privately (Security tab, "Report a vulnerability"); see `SECURITY.md` for scope,
  supported versions (latest release) and the known limits above.
- GitHub links still point at `vanlid/nvolt-pkcs11` (redirects keep working after a repo rename).
