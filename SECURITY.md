# Security policy

pqvolt is a secrets manager, so security reports are welcome and handled first.

## Reporting a vulnerability

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/vanlid/nvolt-pkcs11/security/advisories/new)**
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
