# Plan C — Windows sealers: steps only the user can do

PC is Windows 11; YubiKey PIV slot 9D is never touched.

Since rc2 item 27, CI starts both Windows binaries (amd64 and arm64) and their TPM DLLs on hosted Windows
runners before a release (version, DLL load, software + hybrid round trip) and probes those runners for a TPM.
Everything below that needs the TPM, the YubiKey or Windows Hello stays a step only you can do.

## Setup (once, PowerShell)

**Binary:** take `pqvolt-windows-amd64.exe` (since rc2; the release also carries the same
file as `nvolt-windows-amd64.exe`) from the PR's CI run of the
"Build and Release Binaries" workflow (run it on the PR branch from the Actions
tab or `gh workflow run release.yml --ref feat/hybrid-mobile`; the artifact is kept
1 day), or from the release built from that PR. That build has `-tags "pkcs11
tpm_embed"`, i.e. the built-in TPM module and both sealers. Rename it to `pqvolt.exe`
in a folder of its own and run the commands from there as `.\pqvolt.exe` (shown as
`pqvolt` below; a copy named `nvolt.exe` runs the same commands).

**Scratch identity:** everything below runs in a separate nvolt home, so the real
`~\.nvolt` (and any real vault) is never touched. The built-in TPM module keeps its
token store under that home too (`<home>\pkcs11`), so it starts as a blank token.
Use only the test vault `vanlid/nvolt-test-vault` (clones over SSH: `ssh -T git@github.com`
must greet you).

```powershell
$env:NVOLT_CONFIG = "$env:USERPROFILE\.nvolt-c-test"
$env:NVOLT_PKCS11_PIN = $null      # let pqvolt prompt for the token PIN
```

nvolt commits to the vault, so git needs an identity (`git config --global user.email`
must print something; otherwise set `GIT_AUTHOR_NAME/EMAIL` and `GIT_COMMITTER_NAME/EMAIL`).

Delete `$env:USERPROFILE\.nvolt-c-test` and `$env:USERPROFILE\.nvolt-c-test2` when you are
done (they only hold test keys; the test vault keeps two test machines and the projects
`wintest` and `wintest-fido`, which you may remove).

1. **TPM sealer: AES / AES-GCM support on the wolfPKCS11 TPM token.**
   Enroll a TPM-backed test machine in the test vault, then upgrade it:

   ```powershell
   pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11
   pqvolt init --repo vanlid/nvolt-test-vault --pkcs11 --pkcs11-module embedded --pkcs11-uri 'pkcs11:token=wolfPKCS11;id=%01;type=private'
   pqvolt machine upgrade --sealer tpm
   pqvolt push -p wintest -e default -k GREETING=hello-from-tpm
   pqvolt pull -p wintest -e default     # new process: unseals the seed on the TPM
   ```

   (Upgrade before the first push: the test vault's policy is hybrid, so a machine without
   an ML-KEM key may not write to it. `pqvolt machine upgrade` with no flag picks `tpm` for
   this machine as well, since its key is on the built-in TPM module.)

   Expected, one of:
   - **AES-256 (best):** upgrade succeeds with no warning, ends with
     `Machine <id> upgraded: pq <fingerprint> (sealer tpm), 0 wrap(s) rewritten as v2` and
     asks for the token PIN once. `pull` prints `GREETING=hello-from-tpm` and asks for the
     PIN **once** although it uses both the RSA key and the sealer (they share one token
     session); a second PIN prompt in one command is a bug, report it.
   - **AES-128 fallback:** upgrade succeeds and prints exactly
     `TPM supports only AES-128 for sealing (≈64-bit post-quantum margin)`; `pull` as above.
   - **Unsupported:** upgrade fails with an error (starting `tpm sealer: token cannot ...`)
     ending in
     ``there is no TPM fallback yet (TPM2 seal is not built) and the software sealer needs ~/.nvolt/private_key.pem, which a PKCS#11 machine does not have: this machine stays v1 — keep the vault policy at v1 — or use a YubiKey (`pqvolt machine upgrade --sealer fido2`) or another machine``.
     Do **not** run `--sealer software` on this machine: its key is on the TPM, so there is
     no `~/.nvolt/private_key.pem` to key the software sealer (since rc2 pqvolt says so;
     rc1 wrongly suggested it). The machine stays v1: it can only use vaults whose policy
     is v1, so for this check set the test vault back with `pqvolt vault policy --min-scheme v1`
     (from a machine that may write it), or skip the push/pull lines. Report the error text.

   Report which of the three you got.

   **TPM-checked PIN and migration of rc1 token stores (rc2 item 24 B/C).** On an rc1-made
   store the first rc2 command that logs in also prints "Migrated the TPM token store to the
   TPM-checked PIN scheme (...); backup of the old store: <config>\pkcs11.backup-pre-tpmseal-<date> ..."
   and, after the first successful decrypt, "Deleted the pre-migration TPM token backup ...";
   rc1 cannot use the migrated token. A new token PIN is recommended (`pqvolt pkcs11 set-pin`;
   with pin_mode prompt the migration offers it). Full steps, incl. the rehearsal before the
   real token: rc2-full-test.md section 24.C.

   **wolfPKCS11 2.2 token format (rc2 and later).** rc2's built-in TPM module is wolfPKCS11
   2.2, which rewrites the token store one-way. On a machine whose token store was written by
   rc1 (e.g. the real `%USERPROFILE%\.nvolt\pkcs11`), the first rc2 command that opens the
   built-in TPM module first copies that folder to
   `<config>\pkcs11.backup-wolfpkcs11-2.1-<YYYYMMDD>` (once; a marker file
   `<config>\pkcs11.backup-done` stops repeats) and prints exactly one line:
   `Backed up your TPM token store to <path>. wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder).`
   Check that the line appears exactly once and the folder exists; a second command must not
   print it again. The scratch home above starts blank, so it prints nothing there (nothing to
   back up). If the backup cannot be made (disk full, permissions), pqvolt refuses to open the
   TPM token with an error instead of converting an unbacked store. To go back to rc1, restore
   the backup folder as `<config>\pkcs11`. pqvolt also refuses a token store path longer than
   64 characters (a wolfPKCS11 2.2 limit; a longer path would silently lose key changes): keep
   `NVOLT_CONFIG` short.

   Note on the unsupported case: if the token could create the AES key but then refused
   CKM_AES_GCM, an unused key object labelled `nvolt-pq-seal-<machineID>` stays on the TPM
   token. It is harmless: it is non-extractable, nothing else uses that label, and a
   later `--sealer tpm` attempt reuses it instead of creating another. nvolt has no command
   to delete it; leave it in place (it is removed if the TPM token is ever re-initialised).

2. **FIDO2 sealer: YubiKey hmac-secret through webauthn.dll.**
   (YubiKey setup note, item 24 I: if not done yet, change the PIV factory PIN, PUK and management key yourself
   with `ykman piv access change-pin`, `change-puk` and `change-management-key --generate --protect`; pqvolt never
   checks or changes them. Not part of this check.)
   Uses a **software** test identity, so only the YubiKey's FIDO2 application is used
   (PIV is not involved at all). Use a normal (non-admin) PowerShell window with the
   YubiKey plugged in, the setup above, and a fresh scratch home:
   `$env:NVOLT_CONFIG = "$env:USERPROFILE\.nvolt-c-test2"`.
   Background: `docs/superpowers/notes/2026-12-C-webauthn-notes.md`.
   (`--sealer auto` picks `fido2` only for a machine whose RSA key is on the YubiKey via
   OpenSC; that rule is unit-tested, so it is not part of this check.)

   Before (record the output):

   ```powershell
   ykman piv info                 # note the slot 9D certificate (subject, fingerprint)
   ykman fido credentials list    # asks for the FIDO2 PIN; note the list
   ```

   Then:

   ```powershell
   pqvolt init --repo vanlid/nvolt-test-vault
   pqvolt machine upgrade --sealer fido2
   pqvolt push -p wintest-fido -e default -k GREETING=hello-from-fido2
   pqvolt pull -p wintest-fido -e default    # new process: unseals the seed
   pqvolt pull -p wintest-fido -e default    # again: same result, so the derived key is stable
   ```

   Expected:
   - `upgrade`: **three** Windows Security prompts, each asking for touch + the FIDO2 PIN
     (1: create the credential, 2: derive the key to seal, 3: derive again for the
     round-trip check `machine upgrade` does before it writes anything). It must not offer Windows
     Hello/face/fingerprint as the choice; if it does, report it. It succeeds with no gate error.
     A gate error would read "needs Windows WebAuthn API version 4 or later … this Windows
     reports version N"; report N if you see it.
   - each `pull`: **one** prompt (touch + PIN) and it prints `GREETING=hello-from-fido2`.
   - Exactly one credential, RP ID `nvolt.local`, user = this machine's ID. It is a
     *non-discoverable* credential, so it is stored only as the credential ID inside
     `$env:NVOLT_CONFIG\pq\<machineID>.sealed` and takes no slot on the key. **`ykman fido credentials
     list` shows only discoverable credentials, so its list must be the same as before**
     (no `nvolt.local` entry). If an `nvolt.local` entry does appear, report it: that would
     mean Windows made it resident.
   - `ykman piv info` after: the slot 9D certificate is the same as before (PIV is never touched).

   Optional negative check (only if you have a **second** YubiKey; never reset the FIDO
   application of your main key): plug in only the other key and run `pqvolt pull -p wintest-fido -e default`. Expected:
   an error saying the FIDO2 credential is no longer on this security key and the sealed seed
   is unrecoverable, with "re-run `pqvolt machine upgrade --force` after another machine
   re-grants access". The error may instead be "cancelled or timed out … if Windows said this
   security key is not recognised …" after you close the "not recognised" dialog. Report
   which one, and the HRESULT shown. Plug the main key back in afterwards; `pull` works again.
   (Recovery after a real reset, `pqvolt machine upgrade --force`, never reuses the old
   credential ID: it creates a fresh non-discoverable credential, so expect the three prompts
   of a first upgrade again.)

   Report: the two prompt counts, whether pull worked twice, the before/after ykman outputs,
   and the negative-check message if you ran it.

## Item 26 (machine forget) with the fido2 sealer

Needs a build with item 26. On the scratch home of the fido2 machine above, at the very end:

1. `ykman fido credentials list > fido-i26-before.txt` (FIDO2 PIN).
2. Remove the machine from the test vault (`pqvolt machine rm <id>` from another machine with access), then on
   this home `pqvolt pull` once (or `git -C <clone> pull`) and `pqvolt machine forget <id>`.
3. The plan lists "sealed seed: …\pq\<id>.sealed" and machine-info under "Will delete", the YubiKey PIV key (if
   any) under "Only pqvolt's local reference is removed (hardware untouched)" with "the slot is untouched", and
   "FIDO2 credential on the security key  on the YubiKey: never touched" under "Not touched". Type `yes`.
4. `ykman fido credentials list` equals `fido-i26-before.txt` (the non-discoverable credential is not listed
   anyway; nothing on the key changed) and `ykman piv info` is unchanged.

Report: the plan as printed and the two comparisons.

## Item 29: fido2 sealer on macOS/Linux (libfido2)

The fido2 sealer now also runs on macOS and Linux (libfido2, loaded at runtime) and is byte-compatible with the
Windows path. The real-key check is `rc2-full-test.md`, "Item 29": seal on the PC and open on the Mac, then the
reverse (`machine upgrade --rotate-pq` on the Mac, pull on the PC); Linux optional. Report what that section asks.
