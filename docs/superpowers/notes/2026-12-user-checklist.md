# User checklist (items only the user can do)

Everything below needs hardware or accounts the unattended run could not use. Detailed,
copy-paste steps live in the per-track files next to this one. All live tests use only the
throwaway vault `vanlid/nvolt-test-vault` (never `vanlid/secrets`, never a work repo).

Releases:
- **rc1 = `v1.0.25.2-rc1`** (pre-release, published): what you test now. Its CLI assets are
  **nvolt-named** (`nvolt-windows-amd64.exe`, ...; the binary is `nvolt`), plus the signed APK and the
  unsigned IPA. Android 1.0.25.2 / versionCode 1002502, iOS 1.0.25.2. Rows 1 and 2 can run on rc1
  (type `nvolt` where the row says `pqvolt`); row 6 builds from this branch, not from a release.
- **rc2 = prepared artifacts, NOT cut yet** (pqvolt-named: `pqvolt-android.apk` versionCode 1002503,
  `pqvolt-ios.ipa`, in `~/dev/work/out/rc2/`). Rows 3, 4 and 5 need rc2 (new app IDs). For row 1 on
  rc2, `pqvolt.exe` (`pqvolt-windows-amd64.exe`) comes from the rc2 release once cut, or before that
  from the dev artifacts of `gh workflow run release.yml --ref feat/hybrid-mobile`.
- `v1.0.25.2-p11` (final) is cut only after this list passes and only when you say so.

**PRE-RC2 REQUIREMENT:** before tagging rc2, run `gh workflow run release.yml --ref feat/hybrid-mobile`
(dev channel) and confirm all 6 pkcs11 assets are produced. `build/pkcs11/build-module.sh` gained a
wolfPKCS11 TPM-caps patch (perl, `or die`) that has only been compiled against a mock; if it fails, a
tag would publish without the primary pkcs11 binaries (the release job runs with `always()`).

| # | Where | What | Details |
|---|---|---|---|
| 1 | Windows PC with TPM | rc1: `nvolt-windows-amd64.exe` from v1.0.25.2-rc1; rc2: `pqvolt-windows-amd64.exe` (rc2 release or dev artifacts, see above; its `nvolt-windows-amd64.exe` is the same file): `machine upgrade --sealer tpm` (PIN). Confirms AES-GCM on the wolfPKCS11 TPM token (AES-256, or the AES-128 fallback warning, or a clean refusal) | `checklist-c.md` item 1 |
| 2 | Windows PC + YubiKey | `machine upgrade --sealer fido2` (touch + PIN, one FIDO2 credential; PIV 9D untouched — `ykman piv info` before/after) | `checklist-c.md` item 2 |
| 3 | Pixel 10 | adb Wi-Fi pairing, run `HwTest` on the device (StrongBox P-256 `AGREE_KEY`?), install `pqvolt-android.apk` (rc2; uninstall the old nvolt app first), join test vault, fingerprint | `checklist-d.md` |
| 4 | iPhone | Sideloadly installs the unsigned `pqvolt-ios.ipa` (bundle `dev.vanlid.pqvolt`; delete the old Nvolt app first), trust developer, join, Face ID | `checklist-e.md` |
| 5 | End to end | phone joins → Mac/PC grants → phone reveals `HELLO` → phone adds a secret → PC/Mac reads it | `checklist-d.md` §6, `checklist-e.md` §6–7 |
| 6 | Mac (optional) | install `pqvolt-se` (`make pqvolt-se`; an installed `nvolt-se` still works), re-run integration tests, locked-keychain-over-ssh message | `checklist-b.md` §1–4 |

## Things to know before you start

- **rc2 renames the CLI to `pqvolt`** (based on nvolt by iluxav). Commands below use `pqvolt`;
  `nvolt` still works everywhere: install.sh adds an `nvolt` symlink (a copy on Windows), the
  release carries `nvolt-windows-<arch>.exe` copies, and `NVOLT_*` variables keep working
  (`PQVOLT_*` is accepted too and wins). Vaults, `~/.nvolt`, keychain items and token labels
  keep their nvolt names.

- **Every writer needs the new build before the first v2 machine joins a vault.** Old binaries
  cannot be made to refuse every write; the fail-closed marker `machines/!requires-nvolt-hybrid.json`
  stops old `push`/`sync` before they write, but an old `machine grant` of an RSA machine that has
  no wrap yet can still write a v1 wrap (`Vault.Audit` / `pqvolt status` report it).
  Work-repo vaults (colleagues on upstream) must not get v2 machines.
- **wolfPKCS11 2.2 token format (rc2):** rc2's built-in TPM module rewrites the TPM token store
  one-way. The first rc2 command that opens the built-in TPM module on a store written by rc1 copies
  `<config>/pkcs11` to `<config>/pkcs11.backup-wolfpkcs11-2.1-<YYYYMMDD>` once and prints exactly one line:
  `Backed up your TPM token store to <path>. wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder).`
  If the copy fails, pqvolt does not open the token. Token store paths over 64 characters are refused
  (wolfPKCS11 2.2 limit). Details: `checklist-c.md` item 1.
- `NVOLT_SSH_KEY_PASSPHRASE` (passphrase of an SSH key used as the identity) is **CI only**: it is
  ignored when stdin is a terminal (you are asked instead), removed from pqvolt's environment once read,
  and `pqvolt run` never hands it, or `NVOLT_PKCS11_PIN` (and their `PQVOLT_` aliases), to the command it starts.
- A software machine's ML-KEM seed is sealed with a key derived from the private-key PEM *text*:
  after `machine upgrade`, keep that PEM as is (`rebind` warns).
- `rotate`, `vault policy --min-scheme hybrid`, `machine upgrade --force` are in
  `checklist-b.md`; the policy command refuses while any machine with access has no `pq` key.
- Android sealing/biometric behaviour and the iOS "Face ID prompt makes the app inactive and
  re-locks other environments" behaviour are only confirmable on the devices.
- 8 GB iOS simulator runtime was installed on the internal disk for the iOS tests
  (`xcrun simctl runtime list`; remove with `xcrun simctl runtime delete`).
- Android release signing key: nvolt project `nvolt-android-signing` (cert SHA-256 `C5:B2:C9:63:…:2B:9F:F6:5A`).
  Build with `scripts/android-release.sh` (checks the cert). The rc1 APK was re-signed with it on
  2026-12-05; the earlier temporary `CN=nvolt sideload` key is retired. A different key forces an
  uninstall (= re-join) before update.

## rc2 (prepared, NOT released; cut only when you say so)

Artifacts for rc2 are in `~/dev/work/out/rc2/` (`pqvolt-android.apk`, `pqvolt-ios.ipa`, `SHA256SUMS`).
Product renamed to **pqvolt** (CLI `pqvolt`, `nvolt` alias kept; apps `dev.vanlid.pqvolt`; vault layout,
`NVOLT_*` vars, crypto labels, keychain/keystore names unchanged, pinned by `internal/compat`).
Both apps install as NEW apps: uninstall the old ones, `machine rm` the old phone machines, rejoin once.
New: name field on Join, QR onboarding (`pqvolt mobile link --repo … [--with-token]`), Android lock state +
Push now, iOS visible Add secret + biometry pre-check, sync summary, access-aware Grant screen,
revocation (`machine rm <id>… [--no-rotate]` + apps), About/License, readable `pkcs11 list`.
Details: `checklist-d.md` / `checklist-e.md` (rc2 sections), `2026-12-rulings-and-ledger.md`.
