# Security policy

pqvolt is a secrets manager, so security reports are welcome and handled first.

## Reporting a vulnerability

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/pqvolt/pqvolt/security/advisories/new)**
(the repository's Security tab, "Report a vulnerability").

Please do **not** open a public issue, pull request or discussion for a vulnerability until a fix is
released.

Helpful to include:

- the pqvolt version (`pqvolt version`) and platform (OS, architecture, key source: file key, TPM,
  YubiKey, Secure Enclave, Android StrongBox)
- what an attacker needs (access to the vault repo, a copy of local files, the unlocked machine, ...)
  and what they gain
- steps to reproduce, or a proof of concept

Never send real secrets, private keys, PINs or vault contents. Use a throwaway test vault.

## What happens next

This is a small, volunteer-run project; there is no guaranteed response time, but reports are
looked at as soon as possible. A confirmed issue gets a fix, a GitHub Security Advisory and, where it
applies, a CVE. Reporters are credited in the advisory unless they prefer not to be.

## Supported versions

Only the **latest release** gets security fixes. Release candidates and `dev` builds are for testing
and are fixed by the next build.

## Verifying a release

Release assets are built by `.github/workflows/release.yml` and carry a GitHub artifact attestation
(SLSA build provenance, signed through Sigstore): the CLI binaries, the standalone TPM modules
(`wolfpkcs11-tpm-*`), `pqvolt-android-unsigned.apk`, `pqvolt-ios.ipa` and `SHA256SUMS`. All of them are
built on GitHub-hosted runners except `pqvolt-ios.ipa`, which is built on the project's own Mac runner
when it is up (verify that one without `--deny-self-hosted-runners`). `SHA256SUMS` lists every asset (also `install.sh` and the NOTICE), so a checksum match
against an attested `SHA256SUMS` covers the files that have no attestation of their own. Check a
download with the GitHub CLI:

```bash
gh attestation verify pqvolt-linux-amd64 --repo pqvolt/pqvolt \
  --signer-workflow pqvolt/pqvolt/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

The signed `pqvolt-android.apk` is signed with our release key on our own machine (`deploy/signer`),
not on GitHub. After the signer has uploaded it, a release.yml job without any key checks that it holds
exactly the attested unsigned APK's files and carries our certificate
(`c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a`), then attests it and the final
`SHA256SUMS` (which now lists the signed APK). That attestation says GitHub's release workflow checked
it, not that GitHub signed it. `SHA256SUMS` therefore has two attested versions per release: the one
published first and the one with the signed APK's line.

Each release also publishes `release.json` (version, channel, and every file with its sha256; built
from `SHA256SUMS` by `.github/scripts/release-json.sh`), attested on its own. `pqvolt self-update` reads
it and checks the downloaded binary's sha256 against it; it does not verify attestations in-process yet,
so its trust rests on HTTPS to `github.com` and the integrity of the GitHub release. Verify the result
with `gh attestation verify` as above.

The Windows alias copies `nvolt-windows-*.exe` are byte-identical to `pqvolt-windows-*.exe` and verify
with that attestation (verification is by digest). Releases before 1.0.25.3 attest only the
CLI binaries and the app files, and rc2 and older are attested to `vanlid/nvolt-pkcs11`, the
repository's old name.

## Scope

In scope: this repository: the `pqvolt` CLI (and its `nvolt` alias), the vault format and hybrid
post-quantum wrapping, the PKCS#11/TPM/YubiKey/Secure Enclave/StrongBox key handling, our build
patches and build flags for wolfSSL, wolfTPM and wolfPKCS11, the Android and iOS apps, the release
workflows and the APK signer in `deploy/signer`.

Report elsewhere:

- **Upstream nvolt** (behaviour that is the same in [iluxav/nvolt](https://github.com/iluxav/nvolt)):
  report it upstream as well; we fix it here independently.
- **wolfSSL, wolfTPM, wolfPKCS11 themselves** (not our patches or flags): report to wolfSSL, see
  [wolfSSL security vulnerabilities](https://www.wolfssl.com/docs/security-vulnerabilities/). Feel free
  to tell us too, so we can ship the fix.

## Known limits (by design, documented)

These are not vulnerabilities, but reports showing they are worse than documented are welcome:

- A **file key** machine (`~/.nvolt/private_key.pem`) is protected only by file permissions and disk
  encryption, as in upstream nvolt. Hardware key sources exist for that reason.
- With `pin_mode none`, a hardware key is bound to the machine but anyone using the unlocked machine
  can use it.
- Vault history is git: secrets that existed before a key rotation stay readable to whoever could read
  them before. Only `pqvolt rotate` protects future values.
- The TPM lockout counter is shared by the whole TPM: many wrong pqvolt PINs can also delay other TPM
  users such as Windows Hello.
- The **fido2** sealer works on Windows (webauthn.dll) and on macOS/Linux through Yubico's libfido2,
  loaded at runtime from absolute library directories (Linux also the loader's soname search, never the
  current directory) or an absolute `LIBFIDO2_PATH`: whoever can replace that
  library (or set `LIBFIDO2_PATH`/`DYLD_*`/`LD_*` for the process) can read the hmac-secret output,
  as with any library pqvolt loads (PKCS#11 modules). On macOS/Linux the FIDO2 PIN is typed into
  pqvolt's terminal prompt (Windows asks in its own dialog). A key without a FIDO2 PIN is refused:
  the sealer always uses user verification, so a seed sealed on one OS opens on the others. The
  static `-no-pkcs11-static` Linux binary has no fido2 sealer (it cannot load libraries).
