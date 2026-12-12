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

### Build once, promote

From 1.0.25.3 every CLI binary, standalone TPM module (`wolfpkcs11-tpm-*`) and macOS Secure Enclave
helper (`pqvolt-se-darwin-*`, from 1.0.25.3-rc1) is built **once**, by
`.github/workflows/release.yml` on a push to `develop`, on GitHub-hosted runners. A release candidate
(`v<base>-rc<N>`) or a stable release (`v<base>`) builds no CLI: its run fetches the develop build of
the **same commit**, checks each file's develop attestation (`gh attestation verify --source-ref
refs/heads/develop --source-digest <commit> --deny-self-hosted-runners`, sha256 = attested subject),
smoke-tests it again and publishes those identical bytes. So a binary shows its build, not a channel:
`pqvolt --version` prints `v1.0.25.3 (build <N>, g<commit>)`, the same in dev, rc and stable.

### Attestations

Every asset carries a GitHub artifact attestation (SLSA build provenance, signed through Sigstore):

- CLI binaries, TPM modules and the Secure Enclave helpers: attested by the **develop run** that built
  them;
- `pqvolt-android-unsigned.apk`, `pqvolt-ios.ipa`, `SHA256SUMS` and `release-unsigned.json`: attested
  by the release's own **tag run** (the apps are built per tag). `pqvolt-ios.ipa` may be built on the
  project's own Mac runner (verify that one without `--deny-self-hosted-runners`).

`SHA256SUMS` lists every asset (also `install.sh` and the NOTICE), so a checksum match against an
attested `SHA256SUMS` covers the files that have no attestation of their own. Check a download with
the GitHub CLI:

```bash
# a CLI binary or TPM module (built on develop at the release's commit)
gh attestation verify pqvolt-linux-amd64 --repo pqvolt/pqvolt \
  --signer-workflow pqvolt/pqvolt/.github/workflows/release.yml \
  --source-ref refs/heads/develop --source-digest <commit> --deny-self-hosted-runners
# an app file, SHA256SUMS or release-unsigned.json (built by the tag run)
gh attestation verify SHA256SUMS --repo pqvolt/pqvolt \
  --signer-workflow pqvolt/pqvolt/.github/workflows/release.yml \
  --source-ref refs/tags/<tag> --deny-self-hosted-runners
```

`<commit>` is the release's commit (`git rev-list -n1 <tag>`, or `commit` in its `release.json`).
Releases up to 1.0.25.2 were built per tag: verify those with `--source-ref refs/tags/<tag>`.

The signed `pqvolt-android.apk` is signed with our APK key on our own machine (`deploy/signer`), not
on GitHub. After the signer has uploaded it, a release.yml job without any key checks that it holds
exactly the attested unsigned APK's files and carries our certificate
(`c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a`), then attests it and the final
`SHA256SUMS` (which now lists the signed APK). That attestation says GitHub's release workflow checked
it, not that GitHub signed it. `SHA256SUMS` therefore has two attested versions per release: the one
published first and the one with the signed APK's line.

### release.json and the release key (what `pqvolt self-update` trusts)

Each release publishes `release.json`: the release, its build (base, build number, commit) and every
file with its kind, sha256 and size. `pqvolt self-update` (and, next, the apps) trust it **only** with
`release.json.sig`, a hybrid signature (Ed25519 **and** ML-DSA-65, both must verify; label
`pqvolt/release-json/v1`) by a key compiled into pqvolt. Attestations are not used by self-update.

- **The release key** signs the `release.json` of every release candidate and stable release. It is
  generated on, and never leaves, the signer machine (`deploy/signer`, in its Docker data volume):
  not in GitHub, not in the repository. The signer takes the tag run's attested `release-unsigned.json`,
  checks its attestation (at the commit it names), checks itself that this commit is on `develop` and
  that every CLI binary, Secure Enclave helper and module it lists is the attested develop build of
  that commit, adds the
  signed APK (name, sha256, size), publishes the result as `release.json` and signs it. What it
  protects: someone who controls the GitHub repository or its releases alone cannot make
  `pqvolt self-update` install anything, because they cannot sign a `release.json`, and a tag with a
  changed workflow cannot get other CLI binaries signed. What it does not protect against: the
  develop build itself, and the apps and `release.json` of an attested tag run (as for the APK);
  every signing sends the maintainer a push notification, which is the alarm for that case.
- **The dev key** signs the rolling `dev` release's `release.json`. Like the release key it lives in the
  vault (`vanlid/secrets`, project `pqvolt-dev-signing`) and is used only by the signer; no signing key is a
  GitHub secret. CI publishes the dev release with an attested `release-unsigned.json` only; the signer
  verifies it (attested at `refs/heads/develop` at the commit it names, that commit is develop's head or an
  ancestor, every binary and module attested to develop at that commit) and then signs. Until it has,
  `pqvolt-dev self-update` finds no signed `release.json` and refuses (fail closed). Only
  `pqvolt-dev` trusts it; `pqvolt` and `nvolt` never do, so a leaked dev key cannot reach a release
  install. The dev key was rotated in 25.3 (the old one existed only as a GitHub secret): the new key
  replaces it with no dual-trust window, so dev installs need a one-time reinstall with `install.sh`.
- **Rotation:** the trusted keys are a list in `pkg/core/release/keys.go`. A rotation release trusts
  the old and the new key and is signed with the old one; the release after it is signed with the new
  key and may drop the old one. A lost or compromised release key means: publish a release signed
  with the old key that trusts only a new one if the old key is still yours, otherwise users reinstall
  with `install.sh` (self-update refuses everything not signed by a key it trusts).

self-update verifies the signature **before** it reads `release.json`, then that it is for the
release it was downloaded from and of a channel the binary follows, takes only a strictly higher
build, and checks the downloaded binary's size and sha256 against it. It replaces only what the
release installed next to the binary: on macOS `pqvolt-se` (when it is there as a file; the release's
`pqvolt-se-darwin-<arch>`, size and sha256 from the same signed `release.json`), on Windows the
`nvolt.exe` copy (only when it is byte-identical to the binary being replaced; it gets the same
verified bytes). All files are verified before any is replaced, and replaced all or nothing. Releases are read newest first:
a missing or bad signature on the newest release stops the update (nothing older is tried); an older
release that does not verify, below one that did (a rotated-out key), is only listed as skipped. A
release without `release.json` yet is skipped (the signer uploads `release.json.sig` first). Check a signature yourself with a pqvolt binary:

```bash
pqvolt release-key verify --family release release.json   # pqvolt-dev releases: --family dev
```

`pqvolt-se-darwin-*` is ad-hoc signed (no Apple developer signature or notarization; none is needed:
its Secure Enclave keys live in a blob file pqvolt keeps, and the keychain item is written by pqvolt
through `/usr/bin/security`). Its integrity comes from the attestation, `SHA256SUMS` and the signed
`release.json`, like every other asset.

The build toolchain and sources are pinned: the wolfSSL/wolfTPM/wolfPKCS11 sources by tag **and**
commit (`build/pkcs11/versions.env`; the build refuses a clone at another commit), the llvm-mingw
toolchain of the windows-arm64 module by sha256 (`release.yml`), and every GitHub Action by commit.

The Windows alias copies `nvolt-windows-*.exe` are byte-identical to `pqvolt-windows-*.exe` and verify
with that attestation (verification is by digest). Releases before 1.0.25.3 attest only the
CLI binaries and the app files, have no `release.json`, and rc2 and older are attested to
`vanlid/nvolt-pkcs11`, the repository's old name.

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
