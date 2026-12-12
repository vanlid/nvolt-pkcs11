# pqvolt

*pqvolt, based on nvolt by iluxav*

<div align="center">

```
██████╗  ██████╗ ██╗   ██╗ ██████╗ ██╗  ████████╗
██╔══██╗██╔═══██╗██║   ██║██╔═══██╗██║  ╚══██╔══╝
██████╔╝██║   ██║██║   ██║██║   ██║██║     ██║   
██╔═══╝ ██║▄▄ ██║╚██╗ ██╔╝██║   ██║██║     ██║   
██║     ╚██████╔╝ ╚████╔╝ ╚██████╔╝███████╗██║   
╚═╝      ╚══▀▀═╝   ╚═══╝   ╚═════╝ ╚══════╝╚═╝   
```

**Git-native CLI for encrypted environment variables, with hardware keys and hybrid post-quantum key wrapping**

[![Release](https://img.shields.io/github/v/release/pqvolt/pqvolt?include_prereleases)](https://github.com/pqvolt/pqvolt/releases)
[![License](https://img.shields.io/badge/license-MIT%20%2B%20Commons%20Clause-blue)](LICENSE)

[Documentation](https://pqvolt.github.io/pqvolt/docs.html) • [Releases](https://github.com/pqvolt/pqvolt/releases) • [Quick Start](#quick-start) • [Security](SECURITY.md)

</div>

> **pqvolt** (formerly nvolt-pkcs11) is an unofficial fork of [nvolt](https://github.com/iluxav/nvolt), maintained by
> [vanlid](https://github.com/vanlid). It adds PKCS#11 hardware keys (TPM, YubiKey), EC/X25519 and SSH machine keys,
> hybrid post-quantum key wrapping (classical + ML-KEM-768) and Android/iOS apps.
> nvolt itself is created by [iluxav](https://github.com/iluxav) ([nvolt.io](https://nvolt.io)).
> This fork is not affiliated with nvolt.io: please report problems with it
> [here](https://github.com/pqvolt/pqvolt/issues), not upstream.
>
> The command is `pqvolt`; every install also provides `nvolt` as an alias, so existing
> scripts and nvolt docs keep working. Vaults (`.nvolt/`, `~/.nvolt`) and `NVOLT_*`
> environment variables are unchanged (`PQVOLT_*` is accepted as an alias and wins).

**pqvolt** keeps secrets encrypted in a Git repository. There is no server and no login: each machine
has its own key pair, every environment's master key is wrapped (encrypted) separately for each machine
that may read it, and Git decides who can fetch the ciphertext. All encryption and decryption happens on
the machine.

## Contents

- [Features](#features)
- [Status](#status)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Security model](#security-model)
- [Commands](#commands)
- [Using a hardware key (PKCS#11)](#using-a-hardware-key-pkcs11)
- [Using an SSH key](#using-an-ssh-key)
- [Mobile apps](#mobile-apps)
- [Migration notes (from p11/rc1)](#migration-notes-from-p11rc1)
- [Environment variables](#environment-variables)
- [Development](#development)

## Features

From upstream nvolt:

- **No backend**: vaults are plain files in Git (`.nvolt/` in a project, or a dedicated repo under `~/.nvolt/orgs/`).
- **Per-machine, per-environment access**: secrets are encrypted with AES-256-GCM under an environment master key; each machine gets its own wrap of that key.
- **`.env` workflow**: `push` from a `.env` file or `-k KEY=value`, `pull` as `.env`, `run` a command with the secrets in its environment.

Added by pqvolt:

- **Hybrid post-quantum wraps**: a machine with an ML-KEM-768 key gets a hybrid wrap (classical key agreement + ML-KEM-768, both needed to open it). ML-KEM is never forced by the key type: the [vault policy](#vault-policy) decides (`pqvolt vault policy --min-scheme v1|hybrid`).
- **Machine key types**: RSA (2048-8192; new software keys are RSA-4096), EC P-256, P-384, P-521 and X25519.
- **Hardware keys**: TPM (a built-in wolfPKCS11 TPM module on Linux/Windows, or tpm2-pkcs11), YubiKey PIV and other PKCS#11 tokens, the Mac's Secure Enclave, Android StrongBox. The private key stays on the device. See the [capability table](#key-sources-and-key-types).
- **SSH keys as machine keys**: `--privkey ~/.ssh/id_ed25519` (or RSA/ECDSA) uses your SSH key in place, never copied or changed.
- **Sealed ML-KEM seed**: the post-quantum secret is sealed by the TPM, the macOS keychain, a YubiKey (FIDO2: Windows, macOS, Linux) or the machine's key file.
- **PIN checked by the TPM** (built-in module): a copy of the token store is useless on another computer.
- **Revocation that rotates**: `machine rm` removes a machine and rotates the master key of every environment it could open.
- **Local cleanup**: `machine forget` deletes old key material from this computer.
- **Android and iOS apps**: read, add and grant secrets from a phone, with the key in StrongBox or the Secure Enclave.

## Status

pqvolt is a small, volunteer-run fork in active development. Releases are on
[GitHub Releases](https://github.com/pqvolt/pqvolt/releases), built by the release workflow in three channels:

| Channel | Tag | GitHub release | How to install |
|---|---|---|---|
| stable | `v<upstream X.Y.Z>.<N>-p11`, e.g. `v1.0.25.1-p11` | full release ("Latest") | default of `install.sh` |
| release candidate | `v<upstream X.Y.Z>.<N>-rc<M>`, e.g. `v1.0.25.2-rc1` | prerelease | `PQVOLT_TAG=<tag>` |
| dev | `dev` (rolling, re-pointed at each build; title `v….-dev.<n>.g<commit>`) | prerelease | `PQVOLT_TAG=dev` |

This README describes the **v1.0.25.2 line (rc2)**: hybrid keys, EC/X25519/SSH keys, the TPM-sealed PIN, `machine forget`
and the apps are in the v1.0.25.2 release candidates and dev builds. Until a v1.0.25.2 stable (`-p11`) release exists, the
default install (latest stable) does not have them. Only the latest release gets security fixes (see [SECURITY.md](SECURITY.md)).

Upstream nvolt continues at [iluxav/nvolt](https://github.com/iluxav/nvolt/releases).

## Installation

### Install script

```bash
# macOS and Linux (also Git Bash on Windows): latest stable release
curl -fsSL https://raw.githubusercontent.com/pqvolt/pqvolt/dist/install.sh | sh
```

The script picks the release asset for your OS and architecture, checks it against the release's `SHA256SUMS`,
installs it as `pqvolt` in `/usr/local/bin` and adds `nvolt` as an alias (a symlink; a copy on Windows). On macOS it also
installs `pqvolt-se`, the Secure Enclave helper, next to `pqvolt` (checked against the same `SHA256SUMS`; releases before
1.0.25.3-rc1 have none, and the installer says so). It prints
the version of the binary it just installed, and warns when another `pqvolt` comes first in your `PATH`. Release assets
carry GitHub build attestations; see [Verifying a release](SECURITY.md#verifying-a-release).

- `PQVOLT_TAG=dev` installs the rolling dev build **as `pqvolt-dev`** (no `nvolt` alias), next to a release install;
  `PQVOLT_TAG=<tag>` installs a specific release (e.g. a release candidate) as `pqvolt`.
- `PQVOLT_INSTALL_DIR=<dir>` installs somewhere else.
- `NVOLT_TAG` / `NVOLT_INSTALL_DIR` are accepted too; `PQVOLT_*` wins.

Every release also carries its own `install.sh`. To install a release candidate or dev build with the installer from that
release:

```bash
curl -fsSL https://github.com/pqvolt/pqvolt/releases/download/dev/install.sh | PQVOLT_TAG=dev sh
```

### Updating

```bash
pqvolt self-update --check        # what would be pulled; exit 0 = up to date, 10 = update available, 1 = error
pqvolt self-update                # pull it and replace this binary
pqvolt self-update --channel rc   # follow release candidates from now on (saved for this machine)
pqvolt-dev self-update            # a dev install follows the dev builds
```

Every build is made once, on the `develop` branch; release candidates and stable releases publish the same bytes. So a
binary knows its **build**, not a channel: `pqvolt --version` prints `v1.0.25.3 (build 1234, gabc1234)`. What it
follows comes from outside the binary:

| Installed as | Channel setting | Gets |
|---|---|---|
| `pqvolt` (and the `nvolt` alias) | `stable` (default) | newer stable releases |
| `pqvolt` | `rc` (`--channel rc`) | newer release candidates and stable releases |
| `pqvolt-dev` (`PQVOLT_TAG=dev` with `install.sh`) | none (`--channel` is refused) | newer dev builds |

The channel setting is saved per machine (`self-update.json` in the pqvolt home, `~/.nvolt`). `self-update` only moves
to a strictly higher build: never a downgrade, never across families, and an rc promoted to stable is the same build
(up to date). A binary under another name, or built from source (version `dev`), is not updated.

What it checks: each release's `release.json` (the build, and every file with its sha256 and size) must carry
`release.json.sig`, a hybrid signature (Ed25519 + ML-DSA-65, both must verify) by **pqvolt's release key**, which lives
on the maintainer's signing machine, not on GitHub; `pqvolt-dev` trusts only the separate dev key that signs dev builds. (The dev key changed in 25.3: a `pqvolt-dev` installed before that trusts only the old key and needs a one-time reinstall with `install.sh`; a new dev build is usable by `self-update` only once the signer has signed its `release.json`, about a minute after the push.)
The public keys are compiled into the binary. The signature is checked before `release.json` is read; then that it
belongs to that release, then the downloaded binary's size and sha256. Releases are read newest first: a bad signature
on the newest one stops the update (nothing older is tried); an older release with a bad signature, below one that
verified, is only listed as skipped. See [Verifying a release](SECURITY.md#verifying-a-release).

It downloads the build of the same platform and variant as the running binary (`pqvolt-<os>-<arch>`, `-no-pkcs11-static`
or `-tpm-static`) and replaces the binary in place (a symlink such as the `nvolt` alias is followed; on Windows the
running `pqvolt.exe` is renamed to `pqvolt.exe.old`, removed by the next update). It also replaces what the release
installed next to it, and nothing else:

- macOS: `pqvolt-se` (the Secure Enclave helper), when it is there as a file: the release's `pqvolt-se-darwin-<arch>`,
  checked against the same signed `release.json` (sha256 and size). A `pqvolt-se` that is a symlink (your own build) is
  left alone, with a note.
- Windows: `nvolt.exe` (or `pqvolt.exe`, when you run `nvolt.exe self-update`), but only when it is a byte-for-byte copy
  of the binary being replaced, as `install.sh` makes it; another `nvolt.exe` (an older binary, say) is left alone, with a
  note.
- The `nvolt` alias on Linux and macOS is a symlink: nothing to do.

Every file is downloaded and verified before any is replaced, and they are replaced together: if one fails, the ones
already replaced are put back. It runs only when you run it: no automatic or background checks. The install directory must be writable: for `/usr/local/bin` run
`sudo pqvolt self-update`. Releases before 1.0.25.3 have no `release.json` and are skipped (listed in the output);
install those with `install.sh`.

### Release assets

Download from the [Releases](https://github.com/pqvolt/pqvolt/releases) page if you prefer:

| Asset | What it is |
|---|---|
| `pqvolt-<os>-<arch>` (Windows: `pqvolt-windows-<arch>.exe`, also as `nvolt-windows-<arch>.exe`) | the default build: PKCS#11 (YubiKey/OpenSC, other modules) plus, on Linux and Windows, the **built-in TPM module**. macOS builds have no built-in TPM module. |
| `pqvolt-linux-<arch>-no-pkcs11-static` | software keys only, fully static pure-Go binary (Alpine/scratch/musl containers). No PKCS#11. |
| `pqvolt-linux-<arch>-tpm-static` | fully static, with wolfPKCS11 linked in (built-in TPM module). |
| `wolfpkcs11-tpm-linux-<arch>.so`, `wolfpkcs11-tpm-windows-<arch>.dll` | the TPM module as a separate file (the default binary already embeds it). |
| `pqvolt-se-darwin-<arch>` | the macOS Secure Enclave helper (`machine init --secure-enclave`); install it as `pqvolt-se` next to `pqvolt` (`install.sh` does). Ad-hoc signed, no Apple developer signature: install it with `install.sh` or `curl`, since a browser download is quarantined and macOS then refuses to run it. |
| `pqvolt-android.apk`, `pqvolt-ios.ipa` | the [mobile apps](#mobile-apps) (the APK is signed after the release is published; until then only `pqvolt-android-unsigned.apk` is there). |
| `release.json`, `SHA256SUMS`, `install.sh` | what [`self-update`](#updating) reads (version, channel, sha256 of every file), the checksums, the installer |

`<os>` is `linux`, `darwin` or `windows`; `<arch>` is `amd64` or `arm64`. See
[`build/pkcs11/README.md`](build/pkcs11/README.md#build-variants) for the full variant matrix.

### Build from source

The fork's features are not in the upstream module path, so `go install github.com/iluxav/nvolt/...@latest` fetches
plain upstream nvolt. Build from a clone instead:

```bash
git clone https://github.com/pqvolt/pqvolt.git
cd pqvolt

# PKCS#11 for external tokens/modules (YubiKey/OpenSC, tpm2-pkcs11, SoftHSM); cgo-free:
go install -tags "pkcs11 nethttpomithttp2" ./cmd/pqvolt ./cmd/nvolt

# Software keys only, fully static (matches pqvolt-linux-*-no-pkcs11-static):
CGO_ENABLED=0 go install -tags nethttpomithttp2 ./cmd/pqvolt ./cmd/nvolt

# PKCS#11 + the bundled wolfPKCS11 TPM module (Linux/Windows):
make install-embedded

# Fully static, TPM-only binary (Linux/musl; needs prebuilt static archives, see build/pkcs11/README.md):
make build-tpm

# macOS Secure Enclave helper (needed for machine init --secure-enclave; install.sh installs the released one),
# placed next to pqvolt:
make pqvolt-se
```

`./cmd/nvolt` builds the same program under the alias name. A build **without** `-tags pkcs11` has a `pkcs11` command
that only says "this pqvolt was not built with PKCS#11 support"; `init/join/machine init --pkcs11` need the tag too.
`nethttpomithttp2` (every release build has it) leaves HTTP/2 out of Go's HTTP client: a smaller binary, and pqvolt's
few downloads (self-update, git over HTTPS) work over HTTP/1.1.

## Quick Start

### A vault in your project (local mode)

```bash
pqvolt init                        # creates this machine's key (if none) and a signed vault in ./.nvolt/
pqvolt push -f .env                # encrypt the .env file into the vault
pqvolt pull                        # print the secrets as .env
pqvolt run npm start               # run a command with the secrets in its environment
git add .nvolt && git commit -m "secrets" && git push
```

New vaults are [signed](#signed-vaults) (release 1.0.25.3): `init` prints the vault ID, and a machine without an
ML-KEM key gets one first. `pqvolt init --unsigned` creates an unsigned, upstream-compatible vault instead.

In local mode you commit and push `.nvolt/` yourself. The vault files are in `.nvolt/.nvolt/` (`machines/`,
`secrets/`, `wrapped_keys/`), the layout upstream nvolt uses; the apps read and write it as is. A project vault
whose files sit directly in `.nvolt/` (an older layout the apps used) still works in the apps, in place.

### A dedicated vault repository (global mode)

```bash
pqvolt init --repo org/secrets-repo            # clones into ~/.nvolt/orgs/org/secrets-repo
pqvolt push -f .env.production -e production
pqvolt pull -e production
```

Org vaults are committed and pushed by pqvolt.

### A second machine

```bash
# on the new machine
pqvolt join org/secrets-repo                  # signed vault: shows the vault ID and asks
# on a machine that already has access
pqvolt machine grant <new-machine-id> -e production   # signed vault: asks whether it shows the code, vouches for it
```

`machine grant` prints the new machine's **machine code** (e.g. `RVYK-WSBT-DU02-5QDS-7K3M`) and asks
"Does the device show this code? [y/N]". On the new machine, `pqvolt machine show` prints its own code (an app shows it
under repo screen > This device's code). Only grant when the two are equal: anyone who can push to the vault repo can add
a machine record, and the code is what ties the record to the device in front of you. The code is one fingerprint over
both of the machine's public keys (classical and ML-KEM; classical only for a machine without ML-KEM). Scripts pass
`--fingerprint <code>` instead of answering: a mismatch refuses and grants nothing. Without `--fingerprint` only an
answer of `y`/`yes` grants; a stdin with nothing to read refuses (a piped `y` still works, with a note on stderr).

### Hybrid (post-quantum) wraps

```bash
pqvolt machine upgrade                        # give this machine an ML-KEM-768 key, rewrap its own wraps as hybrid
pqvolt vault policy --min-scheme hybrid       # optional: require hybrid wraps for everyone in this vault
```

### A hardware key instead of a key file

```bash
pqvolt pkcs11 list                                              # show the tokens and keys pqvolt can find
pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11   # TPM: key on an empty token (default EC P-256)
pqvolt init --pkcs11                                            # pick that key as this machine's identity
```

## Security model

### What is encrypted, and how

- Each **environment** has a random 32-byte master key; every secret is encrypted with AES-256-GCM under it.
- The master key is **wrapped** once per machine that has access. Only a machine that can open its wrap can decrypt.
- Wraps live in the vault (`wrapped_keys/<env>/<machine-id>`), machine public keys in `machines/<machine-id>.json`.

### Wraps per scheme

Each wrap uses one scheme, chosen per machine:

| Scheme | Used for | Classical part | Post-quantum part |
|---|---|---|---|
| `v1` (upstream format) | RSA machine without an ML-KEM key | RSA-OAEP-SHA256 | none |
| `classical-v1` | EC/X25519 machine without an ML-KEM key | `p256-ecdh`, `p384-ecdh`, `p521-ecdh` or `x25519` | none |
| `hybrid-v1` | any machine with an ML-KEM-768 key | `rsa-oaep-sha256`, `p256-ecdh`, `p384-ecdh`, `p521-ecdh` or `x25519` | ML-KEM-768 |

A `hybrid-v1` wrap derives its key-encryption key with HKDF-SHA256 from **both** shared secrets (the classical one and the
ML-KEM one), bound to the machine ID, project and environment; the master key is then sealed with AES-256-GCM. Opening it
needs the machine's classical private key **and** its ML-KEM secret. A wrap whose algorithm does not match the machine's
key type is refused before any decryption.

### Vault policy

The key type never forces ML-KEM; the vault policy decides (`pqvolt vault policy`, stored in `policy.json` next to `machines/`):

- **`v1`** (default): machines with an ML-KEM key get hybrid wraps, machines without one get `v1` (RSA) or `classical-v1` (EC/X25519) wraps.
- **`hybrid`**: every wrap must be hybrid. Granting, pushing or syncing for a machine without an ML-KEM key is refused, and so is reading a `v1` or classical-only wrap. Setting it is refused while a machine with access has no ML-KEM key: run `pqvolt machine upgrade` on it first (or remove its access).

### Signed vaults

Release 1.0.25.3. In an unsigned vault anyone with git write access (a leaked token) can forge an environment or swap a
machine's public key and receive the next wrap. In a signed vault a machine uses a file only if it is signed by a machine
that may write it, so such edits are refused.

- **What is signed.** Every machine file (by the machine itself), every membership record in `members/`, every wrap,
  secret, `keyinfo/<env>.json` and `rotation-pending/<env>.json` (by a member **and** by the environment's own key,
  derived from its master key, so only machines with access to that environment can change it), and `policy.json`. Each
  signature is Ed25519 **and** ML-DSA-65; both must verify. A machine's signing key is a random seed wrapped to its own
  classical and ML-KEM keys (the same hybrid wrap as a master key), opened in the same unlock as the wraps: one prompt per
  command where the sealer asks for one. Secrets also bind project, environment, key name and master-key ID.
- **Vault ID and first contact.** `init` makes a throwaway root key, signs the genesis record (the first member) with it
  and deletes it; the vault ID is the root key's fingerprint (`pqv1-...`, shown shortened). Each machine pins the ID per
  vault location in `~/.nvolt/trust/` the first time it sees the vault (`join`, a first clone, or after an opt-in) and
  then refuses any other genesis there, and a location pinned as signed that shows no genesis (no silent downgrade). On
  first contact pqvolt shows the vault ID and the member list and asks; compare the ID with `pqvolt vault show` on a
  machine you trust. Scripts pass `--vault-id <id>` (`init`/`join`) or set `PQVOLT_VAULT_ID`; without a terminal and
  without either, the command stops. The trust store also remembers every member's keys (a key change needs a change
  signed by the previous key), the removals it saw and each environment's key chain (a rotation needs a handover signed
  by the previous environment key; a fork is refused).
- **Members.** The first grant to a machine that joined writes a vouch record once its machine code (which covers its
  signing key) is confirmed on a terminal or given with `--fingerprint <code>` (`--yes` and a piped `y` never vouch);
  `pqvolt machine vouch <id>` vouches without granting. `machine rm` writes a removal record that
  keeps the removed machine's earlier signatures valid (listed by path and hash) and refuses anything it signs later;
  re-admitting it needs `pqvolt machine grant <id> --readmit` (asks). `machine add` (registering someone else's public
  key) is refused: that machine has no ML-KEM or signing key; run `pqvolt join` on it. `sync --auto-grant` grants
  members only; a pending member keeps the environments it already holds, but a new one (and a machine that is not a
  member) needs `machine grant`, which asks for its machine code and vouches first.
- **Switching an existing vault.** `pqvolt vault policy --signed` (one way; asks, `--yes` for scripts) needs an ML-KEM
  key on every machine and access to every environment on this one, else nothing changes. It creates the genesis with
  this machine as member and every other machine as a pending member (it can read and receive wraps, and signs only
  after a member vouches with `pqvolt machine vouch <id>`), and re-signs every file. The other machines show the new
  vault ID and member list on their next command and ask once; a pending machine then publishes its signing key.
- **Verify and repair.** `pqvolt vault verify` checks every signature and lists every file that does not verify (exit
  status non-zero), pending members, and secrets encrypted with an older master key: a branch that added a secret
  merged after another branch rotated. `pqvolt vault verify --fix` repairs those from this machine's own wrap history in
  git (only versions whose signatures verify), and warns when the rotation followed a removal (the removed machine
  could read that value). Only a machine that held the old key can repair; verify names the machines that did.
- **A re-created vault.** A vault deliberately deleted and created again at the same remote has a new ID that pinned
  machines refuse. `pqvolt vault forget-trust` shows the pinned and the current ID, asks, and forgets; the next command
  is a first contact again.
- **Compatibility.** Unsigned vaults (`init --unsigned`, existing vaults that never switch, upstream vaults) are not
  changed. A signed vault carries a second marker, `machines/!requires-pqvolt-signed.json`, and version-3 wraps and
  secrets: upstream nvolt and pqvolt before 1.0.25.3 cannot write to it (they stop with an error). The apps' shared Go
  core follows the same rules: it pins the vault ID from the QR code of `pqvolt mobile link` (or after showing it and the
  member list), opens the phone's signing key in the same unlock as the master key (no extra Face ID or fingerprint
  prompt), never vouches unless asked, and confirms a switch made elsewhere (the apps cannot switch a vault themselves);
  see [Mobile apps](#mobile-apps).
- **Known limits.** A machine trusts what it finds on its first contact. Someone with write access who deletes a
  removal record before a new machine's first clone brings the removed machine back as a member for that new machine
  (machines that saw the removal keep refusing it). So check the member list that first contact shows (or
  `pqvolt vault show`) against a machine you already trust before you confirm, and add new devices from an existing
  member's QR code (`pqvolt mobile link`) or with `--vault-id`. Deleting a file is not detected (git history keeps it).

### Sealers (where the ML-KEM secret lives)

`pqvolt machine upgrade` creates the ML-KEM-768 key and seals its seed on the device (`~/.nvolt/pq/<machine-id>.sealed`):

| Sealer | Where | Notes |
|---|---|---|
| `keychain` | macOS login keychain | Secure Enclave machines (`machine init --key-type p256 --secure-enclave`) |
| `tpm` | AES-GCM key on the machine's PKCS#11 TPM token | key never leaves the TPM; Linux/Windows builds with PKCS#11 |
| `fido2` | YubiKey FIDO2 hmac-secret (WebAuthn PRF): Windows WebAuthn, or libfido2 on macOS/Linux | needs the YubiKey and its FIDO2 PIN; macOS: `brew install libfido2`, Linux: `apt install libfido2-1` (also installs the udev rules) and the `pqvolt-linux-<arch>` binary (not `-no-pkcs11-static`). A seed sealed on one OS opens on the others |
| `software` | AES-256-GCM keyed from the machine's key file | software-key and SSH-key-file machines only |

On Windows, `fido2` uses WebAuthn (webauthn.dll) by default, also in an elevated shell. Direct libfido2 is only used with `NVOLT_FIDO2_DIRECT=1` in an elevated (administrator) process, and then only from an absolute `LIBFIDO2_PATH` (fido2.dll or its folder); without both, pqvolt refuses and names them.

`--sealer auto` (default) picks keychain for a Secure Enclave key, tpm for a wolfPKCS11/TPM module, fido2 for OpenSC
(YubiKey), else software. A token that cannot hold AES-GCM keys (PIV/OpenPGP cards) gets fido2 (Windows, or macOS/Linux
with libfido2, in a terminal, with exactly one FIDO2 key that has a PIN; otherwise the one-line note says why, e.g.
what to install) or, with an SSH key file, software. An explicit `--sealer fido2` skips those checks. A PKCS#11 machine without any working sealer stays classical (`v1`/`classical-v1`): keep the vault
policy at `v1` for it. The apps seal with the phone's hardware (StrongBox on Android, Secure Enclave/keychain on iOS).

With `--publish-sealed`, the **sealed** seed (never the seed itself) is also stored in the vault, bound to the machine ID and
ML-KEM key fingerprint, so the same hardware key can recover it on another computer or after losing `~/.nvolt`. It is on by
default for fido2, opt-in for tpm and software, and not available for keychain. A copy in the vault is only as strong as
its sealer.

### Key sources and key types

The hardware only limits which key types a machine can have (source: `internal/keyprovider/capabilities.go`):

| Key source | Key types pqvolt uses | New keys |
|---|---|---|
| file key (software, or an SSH key file) | RSA 2048-8192, P-256, P-384, P-521, X25519 | RSA-4096 (`machine init`); other types come from an existing key (`--privkey`) |
| TPM (built-in wolfPKCS11 module) | RSA, P-256, P-384 | `pkcs11 generate`: default P-256; rsa2048, rsa3072, rsa4096 (if the TPM reports it), p256, p384 |
| YubiKey / OpenSC PIV | RSA, P-256, P-384 (Ed25519/X25519 need firmware 5.7+ and OpenSC support pqvolt does not rely on) | never generated by pqvolt: use `ykman`. ML-KEM seed: sealer `fido2` (the key's FIDO2 application) on Windows, macOS and Linux |
| Secure Enclave (macOS) | P-256 | `machine init --key-type p256 --secure-enclave` |
| Android StrongBox (app) | P-256 | created by the app on Join |
| other PKCS#11 tokens (SoftHSM, HSMs, OpenPGP cards) | RSA, P-256, P-384, P-521, as the module allows | `pkcs11 generate`: default RSA-2048 |

pqvolt never changes a key that is already there; it refuses, with the reason, what the hardware cannot do (e.g. P-521 or
X25519 on a TPM). EC keys need a module that offers ECDH.

### Protection levels

`pqvolt pkcs11 list` and `pqvolt status` ("Protection:") show how a token key is protected:

| Level | Meaning |
|---|---|
| `TPM-bound, PIN checked by TPM` | built-in TPM module (rc2) or tpm2-pkcs11: the TPM checks the PIN and counts wrong ones; a copy of the token store is useless elsewhere |
| `TPM-bound key, PIN in software` | a built-in TPM token store from p11/rc1 that has not been [migrated](#migration-notes-from-p11rc1) yet |
| `PIN in hardware` | YubiKey/PIV, the Secure Enclave, an HSM slot that reports itself as hardware |
| `software token` | SoftHSM and similar: protected by file permissions |

A file key (`~/.nvolt/private_key.pem`) is protected by file permissions and disk encryption only.

**Protection tags.** `pqvolt status` (this machine and the Registered Machines table), `machine list`, `vault show` and
`pkcs11 list` (per token) also show short tags, e.g. `[hw, pq:fido2]` for a YubiKey machine with a FIDO2-sealed ML-KEM key:

| Tag | Meaning |
|---|---|
| `sw` | software key: a file key (`private_key.pem`, an SSH key file) or a software token (`software token`) |
| `tpm` | TPM-bound key, PIN checked by the TPM (`TPM-bound, PIN checked by TPM`) |
| `tpm, sw-pin` | TPM-bound key, PIN checked in software (`TPM-bound key, PIN in software`) |
| `hw` | PIN in hardware: YubiKey/PIV, Secure Enclave (Mac, iPhone/iPad), Android StrongBox, an HSM slot (`PIN in hardware`) |
| `p11` | another machine's PKCS#11 token whose kind its vault record does not tell |
| `pq:<sealer>` | hybrid machine (ML-KEM key), seed sealed by `sw`, `keychain`, `tpm`, `fido2` or `strongbox` (Android); no `pq` tag: classical only |

This machine's tags in `status` come from its token. Other machines' tags come from their vault record (the module name),
so there `tpm` only says "TPM-bound": where the PIN is checked shows on that machine's own `status`. The apps show the
same tags on their Machines and Access rows and under "This device's code": a phone reads `[hw, pq:keychain]` (iPhone,
iPad) or `[hw, pq:strongbox]` (Android).

**PIN modes** (`--pkcs11-pin-mode`): `prompt` (default, hidden input), `env` (`NVOLT_PKCS11_PIN`), `none`. With `none`, a
TPM key is still bound to the machine, but anyone using the unlocked machine can use it; pqvolt prints one line saying so.

### Compatibility with upstream nvolt

pqvolt reads and writes the same vault layout. A vault with only RSA machines and `v1` wraps stays usable by upstream nvolt.
The first hybrid or classical-only wrap, or the first non-RSA machine, writes `machines/!requires-nvolt-hybrid.json`: older
nvolt/pqvolt builds then stop with an error instead of mis-reading the vault.

### Known limits

These are by design (also listed in [SECURITY.md](SECURITY.md)):

- A **file key** machine is protected only by file permissions and disk encryption, as in upstream nvolt. Hardware key sources exist for that reason.
- With **`pin_mode none`**, a hardware key is bound to the machine, but anyone using the unlocked machine can use it.
- **Git history keeps old wraps**: secrets that existed before a key change stay readable to whoever could read them before. Removing a machine, rotating the ML-KEM key or changing a PIN does not reach into history; only `pqvolt rotate` protects future values.
- The **TPM lockout** counter is TPM-wide: many wrong pqvolt PINs can also delay other TPM users such as Windows Hello.

### Reporting vulnerabilities

For this fork (pqvolt), report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/pqvolt/pqvolt/security/advisories/new),
not upstream. See [SECURITY.md](SECURITY.md) for what to include, supported versions and scope.

## Commands

Every command accepts the global flags `-v/--verbose`, `--debug`, `-q/--quiet`, `--no-color`, plus the
[TPM token migration](#migration-notes-from-p11rc1) flags `--new-pin`, `--keep-pin`, `--keep-backup`, `--rotate-pq`.
`pqvolt <command> --help` shows the full text. `-e/--env` defaults to `default`; `-p/--project` is auto-detected
(`package.json`, `go.mod`, `Cargo.toml`, `pyproject.toml`, else the directory name).

### Vault and secrets

| Command | What it does |
|---|---|
| `pqvolt init [--repo org/repo]` | create this machine's identity (if none) and a vault: `./.nvolt` or a cloned org repo in `~/.nvolt/orgs/`; [signed](#signed-vaults) unless `--unsigned` |
| `pqvolt join [org/repo]` | register this machine in an existing vault; then someone with access runs `machine grant`; a signed vault's ID is shown and confirmed (`--vault-id` for scripts) |
| `pqvolt push` | encrypt secrets into the vault: `-f .env` (`#` comments, a leading `export `, quotes removed), `-k KEY=value` (repeatable), `-e`, `-p`, `--dry-run` |
| `pqvolt pull` | decrypt and print as `.env` (sorted by key): `-e`, `-p` (repeatable, composes projects), `-w/--write` writes `.env` |
| `pqvolt run [command]` | run a command with the secrets as environment variables: `-e`, `-p` (repeatable), `-c "cmd"` |
| `pqvolt sync` | re-wrap keys for all machines in an environment: `-e`, `--rotate`, `--auto-grant` (signed vaults: members only) |
| `pqvolt rotate` | new master key for an environment, re-encrypts its secrets, wraps for every machine with access: `-e`, `-p`, `--all-envs` |
| `pqvolt status` | tree of vaults, projects, environments, machines with [protection tags](#protection-levels); this machine's protection; pending rotations: `-p`, `-e` |
| `pqvolt vault show` | signed or unsigned (with the vault ID), machines with their protection tags, machine codes and status, fingerprints, access, environments |
| `pqvolt vault verify [--fix] [--yes]` | check encrypted files, wraps, machine fingerprints, `keyinfo.json`; signed vaults: every signature, `--fix` repairs secrets encrypted with an older key from git history |
| `pqvolt vault accept-rewrite [--yes]` | accept a rewritten remote history of the shared vault repo after reviewing it (see below) |
| `pqvolt vault policy [--min-scheme v1\|hybrid]` | show or set the [vault policy](#vault-policy) |
| `pqvolt vault policy --signed [--yes]` | switch an existing vault to [signed changes](#signed-vaults) (one way) |
| `pqvolt vault forget-trust [--yes]` | forget the vault ID this machine pinned for a vault that was deliberately re-created |
| `pqvolt version` | print the version (also `pqvolt --version`) |
| `pqvolt self-update` | update this binary from GitHub releases: `--check`, `--channel stable\|rc\|dev` (see [Updating](#updating)) |

**Rewritten history.** pqvolt's own clones of the shared vault repo (the CLI in global mode, and the apps) remember the last remote commit they accepted. If the remote branch later no longer contains it (a force push, reset or rewind), `pqvolt sync`/`pull` and the apps refuse with `history rewritten` and pull nothing. If the rewrite was intended, `pqvolt vault accept-rewrite` checks every org vault under `~/.nvolt/orgs/`, shows for each rewritten one the commits that disappeared and the local unpushed changes that will be discarded, asks, and then follows the new history; the apps offer the same as **Review rewrite** on the error banner. In a project vault (`.nvolt/` in your own repo) pqvolt runs no git: before it reads or writes the vault it checks the default branch as your git last fetched it (`origin/HEAD`, else `origin/main` or `origin/master`), so local commits, branch switches and rebased feature branches never trip it. Following a rewrite with `git pull` or `git reset` does not accept it; `pqvolt vault accept-rewrite` does, and there it only records the new history as seen (your branches, commits and files stay as they are). Shallow clones (CI checkouts) are not checked.

`init`, `join` and `machine init` take `--pkcs11 [--pkcs11-module M] [--pkcs11-uri U] [--pkcs11-pin-mode prompt|env|none]`
to use a key on a token. `init`/`join` take `--unsigned` (a new vault without signatures, upstream-compatible) and
`--vault-id <id>` (the signed vault ID a script expects; refused for a new or unsigned vault). `init`/`join` take `--adopt-identity` to take over, without asking, the identity the local vault
lists for this machine's key (the same hardware key on a new computer; only for a vault you trust).

```bash
pqvolt push -f .env.production -e production
pqvolt push -k API_KEY=abc123 -k DB_PASSWORD=secret -p my-backend -e staging
pqvolt pull -p db-connections -p file-storage
pqvolt run -e production ./app
pqvolt rotate -p myapp --all-envs
pqvolt vault policy --min-scheme hybrid
```

### Machines

| Command | What it does |
|---|---|
| `pqvolt machine init` | create this machine's identity without touching a vault |
| `pqvolt machine add <name>` | generate a key pair for CI or another device (prints the private key), or register an existing public key: `--pubkey pub.pem`, `--pkcs11 --pkcs11-uri U` (RSA); refused in signed vaults (use `join` there) |
| `pqvolt machine grant <machine-id>` | give a machine access to an environment: `-e`, `-p`; asks whether the device shows the printed machine code, `--fingerprint <code>` compares instead (scripts); signed vaults: the first grant vouches (the code, which covers the signing key, must be confirmed on a terminal or given with `--fingerprint`; `--yes` skips only the last question), `--readmit` re-admits a removed machine |
| `pqvolt machine show` | this machine's ID and machine code; `--qr` also prints its machine QR for the apps' "Approve by scan" |
| `pqvolt machine vouch <machine-id>` | signed vaults: vouch for a machine's signing key (pending machines after `vault policy --signed`) once its machine code is confirmed on a terminal or given with `--fingerprint <code>`; `--yes` skips only the last question |
| `pqvolt machine list` | list machines with access, with their machine codes and [protection tags](#protection-levels) (signed vaults: also their status) |
| `pqvolt machine rm <name>...` | remove machines and their wraps everywhere, then rotate each affected environment's master key: `--no-rotate`, `--force` |
| `pqvolt machine upgrade` | give this machine an ML-KEM-768 key and rewrap its own wraps as hybrid: `--sealer`, `--publish-sealed`, `--rotate-pq`, `--republish-pq`, `--force` |
| `pqvolt machine forget [<id>]` | delete what this computer holds of a machine identity's keys: `--retired`, `--force`, `--yes` |
| `pqvolt rebind` | move this machine's identity between a key file and a token, same key: `--software [--privkey F]`, `--pkcs11 [--pkcs11-uri U]` |

**`machine init`** variants:

```bash
pqvolt machine init                                    # software RSA key (~/.nvolt/private_key.pem)
pqvolt machine init --key-type p256 --secure-enclave   # macOS: P-256 in the Secure Enclave + ML-KEM seed in the keychain
pqvolt machine init --privkey ~/.ssh/id_ed25519        # an existing SSH key, used in place
pqvolt machine init --privkey key.pem                  # an existing RSA PEM key (copied to ~/.nvolt/private_key.pem)
pqvolt machine init --pkcs11                           # the key already on a token (RSA or EC P-256/P-384)
```

The Secure Enclave variant needs the `pqvolt-se` helper next to `pqvolt` (`install.sh` installs it on macOS; from source:
`make pqvolt-se`) and an unlocked login keychain;
it creates a hybrid machine in one go. An existing identity is never replaced. Add the machine to a vault afterwards with
`pqvolt init` / `pqvolt join` and ask a machine with access to grant it.

**`machine rm`** computes everything in memory first and writes nothing if a step fails; org vaults are committed and pushed
once, and a failed push rolls back. It refuses to remove the current machine, the last machines that can open an
environment (unless `--force`, which leaves that environment unreadable) and, with or without `--no-rotate`, a machine
that holds an environment this machine cannot open: run the removal from a machine with access to every environment the
removed machine is in. The apps follow the same rule. `--no-rotate` records a "rotation pending" entry that `pqvolt status` shows and `pqvolt rotate` clears.

```bash
pqvolt machine rm alice-laptop old-ci
pqvolt machine rm --no-rotate alice-laptop
```

**`machine upgrade`** works on RSA machines, EC token machines and SSH-key-file machines (Secure Enclave machines get their
ML-KEM key from `machine init`). It updates every org vault under `~/.nvolt/orgs/` that lists this machine and the project
vault in the current directory; run it in other project directories too. Running it again is a no-op.

```bash
pqvolt machine upgrade
pqvolt machine upgrade --sealer software     # software-key machines only
pqvolt machine upgrade --publish-sealed      # also publish a tpm/software sealed seed
pqvolt machine upgrade --rotate-pq           # new ML-KEM key (and, for the tpm sealer, a new sealing key)
pqvolt machine upgrade --republish-pq        # publish the current ML-KEM key in a vault that lists an older one
```

**`machine forget`** deletes, for one machine ID: its key pair and ML-KEM sealing keys on a TPM or SoftHSM-type token, its
macOS keychain item and Secure Enclave key, `~/.nvolt/pq/<id>.sealed` (and `.prev`/`.new`), pqvolt's own
`~/.nvolt/private_key.pem` copy, and `machine-info.json` if it is this computer's identity. Vaults are not changed.
Never touched: YubiKey/PIV slots (only pqvolt's reference goes; manage the slot with `ykman`), an SSH key file used with
`--privkey`, a FIDO2 credential, token store backups (listed; delete them yourself). It is refused while the machine is
still in `./.nvolt` or an org vault under `~/.nvolt/orgs/` (local clones: `git pull` them if in doubt), unless `--force`.
It lists what it deletes and asks for `yes`; `--yes` for scripts. `--retired` deletes only what the current identity no
longer uses (the old backing after `rebind`, leftovers of a post-quantum key rotation); `rebind`, `machine upgrade --rotate-pq`
and `machine rm` offer it when there is something to delete. Token copies left by rebinds made before rc2 were not recorded:
delete them with the token's own tools.

```bash
pqvolt machine forget old-laptop-3f2a1b
pqvolt machine forget --retired
pqvolt machine forget ci-runner-9c1d --yes
```

### PKCS#11 (builds with PKCS#11 support)

| Command | What it does |
|---|---|
| `pqvolt pkcs11 list` | modules, tokens and keys (type, size, usable or why not, protection), with a hint to create a key where there is none: `--pkcs11-module` |
| `pqvolt pkcs11 generate --token T` | generate a key pair on an **empty** token: `--key-type rsa2048\|rsa3072\|rsa4096\|p256\|p384\|p521`, `--id`, `--label`, `--pkcs11-module`, `--pkcs11-pin-mode` |
| `pqvolt pkcs11 import --token T --privkey F` | import an RSA PEM key or an OpenSSH key (ssh-rsa 2048-4096, ecdsa P-256/P-384; P-521 if the token accepts it) onto a token; the file is never changed: `--id`, `--label`, `--pkcs11-module`, `--pkcs11-pin-mode` |
| `pqvolt pkcs11 set-pin` | change a token's PIN (asks for the current and the new one): `--pkcs11-module`, `--token` (default: this machine's) |

`generate` never adds to, overwrites or replaces keys: if the token already holds a key, nothing is created. It never
generates on a PIV card (YubiKey): use `ykman` there. Without `--key-type` it makes EC P-256 where the token does ECDH (the
TPM) and RSA-2048 elsewhere. `import` is refused by tokens that do not allow it (a YubiKey via OpenSC); ssh-ed25519 keys
cannot go onto a token (use them as a [software identity](#using-an-ssh-key)).

```bash
pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11
pqvolt pkcs11 generate --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --token my-token --key-type p384
pqvolt pkcs11 import --token my-token --privkey ~/.ssh/id_ecdsa
pqvolt pkcs11 set-pin
```

### Mobile

| Command | What it does |
|---|---|
| `pqvolt mobile link --repo <org/repo>` | print a QR code (and the link) for the apps' "Scan QR" button; `--with-token` also puts a GitHub token in it; a signed vault's pinned ID goes in as `&vault=` (`--vault-id` to set it) |

```bash
pqvolt mobile link --repo myorg/vault
NVOLT_GITHUB_TOKEN=github_pat_... pqvolt mobile link --repo myorg/vault --with-token
```

Only `https://github.com` repositories are accepted. With `--with-token` the token comes from `NVOLT_GITHUB_TOKEN` or a
hidden prompt, never from the command line, and the QR code then contains a secret: anyone who photographs it gets access
to the repo. Show it only to your own phone. The app keeps using the token for Sync and Push, so do not delete it on
GitHub while the app needs it: use a token made for that phone (fine-grained, this repo only, Contents read/write), and
revoke it and link again if someone else may have seen the code.

The apps show the same QR code for a GitHub repo they already have (repo screen > Show QR), built by the same code, so
another phone or tablet can add the repo by scanning it, without a computer. The link format is
`nvolt://add?repo=<repo>[&vault=<id>][&token=<token>]`; `vault` is the vault ID of a signed vault: the app that scans
it checks that the repo is that vault and trusts it without asking (an app shows its own repo's QR with the vault ID
only once it trusts it). Apps before 1.0.25.3 ignore it.

`pqvolt machine show --qr` prints this machine's **machine QR**: `nvolt://machine?id=<machine-id>&fp=<machine code>`
(`&vault=<id>` reserved like above). It holds no key and nothing secret; git stays the way machines reach the vault
(`join` writes `machines/<id>.json`, `grant` writes the wraps). An app scans it with "Approve by scan" on its Grant
screen, looks the ID up in its pulled copy of the vault and offers Grant only when the record's code is the same. The
apps show their own machine QR too (repo screen > This device's code), so a phone can approve a tablet without a
computer: old device shows the repo QR, new device scans it and joins, new device shows its machine QR, old device scans
it and grants.

The machine code: `SHA-256("nvolt/machine-fingerprint/v1" || len || classical SPKI DER || len || "ml-kem-768" || len ||
ML-KEM public key)` (16-bit big-endian lengths; empty pq parts for a classical-only machine), first 100 bits in Crockford
base32 as five groups of four. Test vectors: `testdata/vectors/machine-code/`.

In a **signed vault** the code also covers the machine's signing key, because a vouch pins that key: label
`nvolt/machine-fingerprint/v2`, followed by the same three parts plus the Ed25519 and the ML-DSA-65 signing public keys
(`machine-codes-v2.json`). `machine show`, `machine list`, `vault show`, the machine QR and the apps show this code in
signed vaults; unsigned vaults keep the v1 code. A vouch or re-admission needs the code confirmed on a terminal or
`--fingerprint <code>` (`--yes` and a piped `y` never vouch), and the code is compared again with the machine file at
the moment the vouch is written. `machine show` warns when the vault's record carries a signing key that is not this
machine's.

## Using a hardware key (PKCS#11)

pqvolt can keep this machine's private key on a token instead of in a file. The key is created on the device (or imported
onto it); pqvolt only reads the public key and asks the token to decrypt or do key agreement.

```bash
pqvolt pkcs11 list      # tokens and keys pqvolt can find
pqvolt init --pkcs11    # pick one and make it this machine's identity (new machine)
pqvolt push -f .env     # push/pull/run then work as usual; the token opens your wraps
```

Already have a machine? Move its identity onto the token (same key) with
`pqvolt rebind --pkcs11 --pkcs11-uri 'pkcs11:token=<label>;id=%01;type=private'`, and back with `pqvolt rebind --software`.

**Finding the module.** pqvolt talks to the token through a PKCS#11 module (a `.so` on Linux/macOS, a `.dll` on Windows,
installed by OpenSC or the vendor's software) and checks the common install locations. If it cannot find yours, pass
`--pkcs11-module /path/to/opensc-pkcs11.so` (Windows: `"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"`)
or set `NVOLT_PKCS11_MODULE`. Nothing shows up? Install OpenSC: `sudo apt install opensc pcscd` (Debian/Ubuntu),
`brew install opensc` (macOS), `winget install OpenSC.OpenSC` (Windows). `pkcs11-tool --list-slots` (from OpenSC) confirms
the card is seen at all.

### YubiKey (PIV)

Create the key with `ykman` (pqvolt never generates on a PIV card, because a slot that looks empty may hold a key); the
`pkcs11 list` hint shows the commands, e.g. `ykman piv keys generate --algorithm ECCP256 <slot> pub.pem` plus
`ykman piv certificates generate --subject "CN=pqvolt" <slot> pub.pem`. RSA, P-256 and P-384 keys work. For the ML-KEM
seal, `--sealer fido2` uses the YubiKey's FIDO2 application (Windows; macOS/Linux with libfido2). More detail:
[`docs/pkcs11-yubikey-runbook.md`](docs/pkcs11-yubikey-runbook.md).

**Change the factory PIN, PUK and management key.** A new YubiKey's PIV application ships with well-known defaults. Change
them once with `ykman piv access change-pin`, `ykman piv access change-puk` and
`ykman piv access change-management-key --generate --protect`. That is the device owner's job: pqvolt never checks or
changes them.

### The built-in TPM module (Linux, Windows)

The default Linux/Windows binary embeds a wolfPKCS11 module backed by the machine's TPM: no OpenSC or external module
needed. Select it with `--pkcs11-module embedded`; its token label is `wolfPKCS11`, and a blank token is set up on the
first `generate`/`import`. The token store is `~/.nvolt/pkcs11` (path at most 64 characters).

```bash
pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11
pqvolt init --pkcs11 --pkcs11-module embedded --pkcs11-uri 'pkcs11:token=wolfPKCS11;id=%01;type=private'
pqvolt machine upgrade          # hybrid, ML-KEM seed sealed by the TPM
```

The token's storage key is a TPM-sealed object whose authorization is your PIN: the TPM checks the PIN and counts wrong
ones toward its dictionary-attack lockout (TPM-wide; on Windows the OS sets the limits). The PIN does not cross the bus in
clear. A copy of `~/.nvolt/pkcs11` is useless on another computer, even with the PIN. With `--pkcs11-pin-mode none` the
token gets an empty PIN: still bound to this machine (protects against copying, not against someone using it). Change the
PIN with `pqvolt pkcs11 set-pin`.

### tpm2-pkcs11 instead (Linux)

The tpm2-software module also checks the PIN in the TPM. It needs a resource manager (`tpm2-abrmd` or `/dev/tpmrm0`) and a
token made with `tpm2_ptool`; then use `--pkcs11-module /usr/lib/<triple>/libtpm2_pkcs11.so.1` with an RSA key
(`--key-type rsa2048`). It has no AES-GCM and no ECDH, so EC keys and the tpm sealer do not work with it: such a machine
stays classical unless it has another sealer. `TPM2_PKCS11_LOG_LEVEL=0` silences its "Mechanism not supported" lines.

## Using an SSH key

An existing OpenSSH private key can be this machine's identity:

```bash
pqvolt machine init --privkey ~/.ssh/id_ed25519
pqvolt join org/secrets-repo
```

- Supported: ssh-ed25519 (used as X25519), ssh-rsa 2048-8192, ecdsa-sha2-nistp256/384/521. FIDO2 keys (sk-*) are refused: they can only sign (use `machine upgrade --sealer fido2` for a security key).
- The key file is referenced by path and read on every use; it is never copied, moved or changed. A passphrase-protected key asks for its passphrase once per command; `NVOLT_SSH_KEY_PASSPHRASE` supplies it in CI only (ignored on a terminal, never passed to commands started by `run`).
- In a `v1` vault the machine gets a classical-only wrap; `pqvolt machine upgrade --sealer software` adds an ML-KEM key.
- If the file moves: `pqvolt rebind --software --privkey <new path>`.
- `pqvolt pkcs11 import --token T --privkey ~/.ssh/id_ecdsa` puts a **copy** of an RSA/ECDSA key on a token instead.

## Mobile apps

The Android and iOS apps open the same vaults from a phone. The phone is a machine of its own: its key is created in
hardware on Join (Android StrongBox P-256; iOS Secure Enclave P-256) and its ML-KEM seed is sealed there; a fingerprint or
Face ID/Touch ID unlocks it.

- Add a vault repo by URL or by scanning the QR code from `pqvolt mobile link`; a GitHub token gives the app access to the repo.
- Other git hosts (GitLab, Gitea/Forgejo/Codeberg, Bitbucket, self-hosted): add the repo by its `https://` URL. The app
  shows the host and asks once for a token for that host (user name optional; defaults: GitLab, Gitea and others
  `oauth2`, Bitbucket `x-token-auth`). Each token is stored on the phone for its host only and sent only to that host
  over https (never to GitHub, never through a redirect to another host). Settings lists the hosts and removes a token.
  QR codes stay GitHub-only. The repo needs at least one commit (create it with a README); a repo without any commit is
  refused. Tested: GitHub on devices; Gitea/Forgejo/Codeberg in CI against a Forgejo server (`scripts/forgejo-test.sh`);
  gitlab.com has a CI check of its own that runs once its test account is set up; Bitbucket is expected to work but is
  not tested yet.
- Join, then have a machine with access grant the phone (`pqvolt machine grant <phone-id> -e <env>`, which asks
  whether the phone shows the printed machine code: repo screen > This phone's code / This iPhone's code; one
  fingerprint or Face ID to read the phone's keys).
- Reveal, copy (cleared from the clipboard after 60 s), add, edit and delete secrets; push and sync. Edit (shown while a
  value is revealed) copies it into "New value" to change it; that draft is cleared when the value hides (30 s, Hide,
  Lock, leaving the app or the screen).
- Show QR (repo screen, GitHub repos): the `pqvolt mobile link` QR code of the repo, for adding it on another device.
  Repo only by default; "Include this phone's token" (off whenever the screen opens) asks for a fresh fingerprint or
  Face ID first, then adds the app's GitHub token with the same warning as `--with-token`: the other device then uses the same token, and revoking it cuts off both. Tokens of
  other git hosts never go into a QR. A code with the token is kept out of screenshots, screen recordings and the app
  switcher (Android: the whole app is; iOS: best effort for screenshots).
- Grant other machines, re-wrap a v1 wrap as hybrid, revoke machines (with or without rotation). Every machine on the
  Grant screen shows its machine code; tapping one shows the code and offers "Scan device QR" (Grant only when the
  scanned code matches the vault's record; a mismatch offers only Close) or "Codes match, grant" after comparing by eye
  (no camera, or an SSH-only server: compare with `pqvolt machine show`). "Approve by scan" scans first and looks the
  machine up.
- New project (repo screen, org vaults) and New environment (environments screen): like the first `pqvolt push -p
  <new> -e <new>`, a new key wrapped for this device only (one fingerprint or Face ID checks that the device's record
  in the repo holds its own keys), named by the CLI's rules (the project name is shown as it will be saved); pushed at
  once. Grant other machines afterwards.
- Rotate key (key list; also "Rotate key now" on a "Rotation pending" banner): `pqvolt rotate -e` for that
  environment, same machines, pushed at once.
- Machines (repo screen): every machine of the repo; Remove is `pqvolt machine rm` for one machine (its record and its
  access to every environment, listed in the confirmation). "Rotate the keys (recommended)" is on by default (one
  fingerprint or Face ID for the environments not unlocked yet); off records "rotation pending" and, in an unsigned
  vault, still asks for one fingerprint or Face ID (this device's keys, as for Revoke). Refused for this
  device's own machine and for the last machine that can open an environment (no `--force` in the apps).
- Import .env (key list): paste a `.env`, read exactly as `pqvolt push -f` reads it (`#` comments, `export `, quotes);
  Check lists the key names it adds and replaces, Import writes them (Push publishes). Copy as .env asks first, then
  puts every value on the clipboard as `pqvolt pull -w` writes it (cleared after 60 s; never shown on screen). No share
  sheet.
- [Signed vaults](#signed-vaults) (1.0.25.3): the repo screen shows "Signed vault <short ID>" (tap: the vault ID and
  members) or "Unsigned vault". Scanning a QR code with the vault ID adds and trusts the vault ("Signed vault <ID>
  added."); added by URL (or by a QR code without it), or switched to signed on a computer, the app shows the vault ID
  (the 20-character short form large, the full ID small) and the members with their signing keys, to compare with
  `pqvolt vault show` on a computer you trust, and asks once ("Trust this vault"). Until then the vault is not used
  ("Review vault ID"). Files that do not verify are listed as "Unverified" with the reason and cannot be revealed,
  copied or edited. Granting a machine that is not a member yet shows its machine code (it covers the signing key, so
  a matching scan of the device's machine QR checks it too) and its signing, device and PQ key fingerprints, and asks
  before it vouches ("Vouch and grant"); machines waiting after a switch get "Vouch" (compare the code). The core writes
  the vouch only if the machine file still has the code the user confirmed. A removed machine is re-admitted from a
  computer (`pqvolt machine grant <id> --readmit`). A device's code screen shows its own code and signing key, and a
  red warning (nobody may vouch for it) when the vault's record carries another signing key, none, or one this device
  does not hold. New environment, Rotate key, Remove machine and .env import/export sign their
  changes like the CLI. "Forget trust for this vault" (behind a confirmation) is the app's `pqvolt vault forget-trust`
  for a vault re-created at the same address. Unlock stays one fingerprint or Face ID (it also opens the signing key).
  Show QR draws no code while the vault cannot be checked (e.g. a vault ID mismatch), and a scanned token is stored
  only after its repo was added. A repo whose clone holds a symbolic link, or whose pinned vault changed its layout
  (org / project) in git, is refused with the reason: remove it and add it again (the app has no per-repo Remove yet).

Install: `pqvolt-android.apk` (needs a phone with StrongBox) and `pqvolt-ios.ipa` (sideload; needs Face ID or Touch ID)
from the [Releases](https://github.com/pqvolt/pqvolt/releases) page.

## Migration notes (from p11/rc1)

- **Apps**: the apps were renamed to pqvolt (Android `dev.vanlid.pqvolt`, iOS `dev.vanlid.pqvolt`), so they install as new apps and cannot see the old app's keys. Remove the old phone machine with `pqvolt machine rm <old id>`, uninstall the old app, install pqvolt and join once.
- **Binary name**: the command is `pqvolt`; `nvolt` keeps working as an alias. `PQVOLT_*` environment variables are accepted next to `NVOLT_*`.
- **wolfPKCS11 2.2 token format**: the first use of the built-in TPM module copies the token store to `~/.nvolt/pkcs11.backup-wolfpkcs11-2.1-<date>` and prints one line. pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder). A >= 2.2 module refuses a token store path over 64 characters: move the folder and point `NVOLT_CONFIG` or `WOLFPKCS11_TOKEN_PATH` at it.

**TPM token store migration (built-in module).** The first rc2 command that logs into an older token store migrates it:

1. It copies the store to `~/.nvolt/pkcs11.backup-pre-tpmseal-<date>`, re-keys it into the TPM-sealed scheme and prints one line.
2. **New PIN**: with `pin_mode prompt` it offers a new PIN (Enter keeps the current one); `env`/`none` never ask (use `--new-pin` / `NVOLT_PKCS11_NEW_PIN`, or `pqvolt pkcs11 set-pin` later). A new PIN is recommended: copies of the token store made before the migration (File History, OneDrive, disk images) keep the old, weaker protection.
3. **Backup**: the backup has the old protection and is deleted after the first successful vault decrypt (`--keep-backup` or `NVOLT_KEEP_TOKEN_BACKUP=1` keep it; on an SSD a deleted folder is not guaranteed to be erased physically).
4. **Post-quantum key**: on a hybrid machine whose ML-KEM seed is sealed on the token, the migration also rotates the ML-KEM key (new sealing key and new key, published in `./.nvolt` and the org vaults under `~/.nvolt/orgs/`; `pin_mode prompt` asks, `env`/`none` need `--rotate-pq`). Other vaults keep the old key: run `pqvolt machine upgrade --republish-pq` there and ask a machine with access to `pqvolt machine grant <id> -e <env>`.

Older pqvolt/nvolt binaries cannot use a migrated token. What a new PIN does **not** do: an old copy of the token store
still opens with the OLD PIN on the same computer (same TPM), and holds the same TPM machine key (never rotated by the
migration) and, without an ML-KEM rotation, the same sealing key. Only `pqvolt machine upgrade --rotate-pq` plus a new
machine key (`pqvolt rebind`) and `pqvolt rotate` of the environments take that away; delete old copies of `~/.nvolt` where
you can. Old wraps in vault git history still open for someone holding an old store copy and the old PIN: run
`pqvolt rotate` in those environments to protect future values.

Builds up to v1.0.25.2-rc1 failed TPM operations intermittently (`CKR_ENCRYPTED_DATA_INVALID`, `CKR_FUNCTION_FAILED`,
`CKR_DEVICE_ERROR`): a bug in our code (calls into the module from varying OS threads), fixed in rc2. A failure that still
occurs is a real TPM or token error.

## Environment variables

`PQVOLT_<X>` is accepted for every `NVOLT_<X>` and wins.

| Variable | Use |
|---|---|
| `NVOLT_CONFIG` | config folder instead of `~/.nvolt` |
| `NVOLT_PKCS11_MODULE` | default PKCS#11 module path |
| `NVOLT_PKCS11_PIN` | token PIN with `--pkcs11-pin-mode env` |
| `NVOLT_PKCS11_NEW_PIN` | new PIN for `pkcs11 set-pin` / the TPM migration in scripts |
| `NVOLT_KEEP_TOKEN_BACKUP=1` | keep the pre-migration token store backup |
| `NVOLT_ROTATE_PQ=1` | rotate the ML-KEM key during the TPM migration without asking |
| `NVOLT_SSH_KEY_PASSPHRASE` | SSH key passphrase, CI only (ignored on a terminal) |
| `NVOLT_GITHUB_TOKEN` | GitHub token for `mobile link --with-token` |
| `PQVOLT_VAULT_ID` | the signed vault ID a script expects on first contact (any command) |
| `NVOLT_SE_HELPER` | path to the `pqvolt-se` helper |
| `WOLFPKCS11_TOKEN_PATH` | built-in TPM module token store (default `<config>/pkcs11`) |

`pqvolt run` removes `NVOLT_SSH_KEY_PASSPHRASE` and `NVOLT_PKCS11_PIN` (and their `PQVOLT_` aliases) from the command's
environment.

## Development

```bash
make deps      # install dependencies
make fmt       # format
make lint      # lint
make test      # tests
make build     # bin/pqvolt + bin/nvolt alias symlink
make check     # fmt + lint + test
```

```
cmd/pqvolt/          main entry point (cmd/nvolt: same program, alias name)
tools/pqvolt-se/     macOS Secure Enclave helper
internal/cli/        CLI commands
internal/vault/      vault management
internal/keyprovider/ machine key sources: key file, SSH key, PKCS#11, Secure Enclave; capability table
internal/pkcs11/     PKCS#11 (Cryptoki) client, compiled with the `pkcs11` build tag
pkg/core/            hybrid wraps, key types, sealers, SSH key parsing (shared with the apps)
pkg/mobile/          library for the Android/iOS apps (gomobile)
mobile/android, mobile/ios   the apps
build/pkcs11/        wolfPKCS11 TPM module build
```

## Contributing

Contributions to this fork are welcome here; changes that belong in nvolt itself are best proposed to
[upstream](https://github.com/iluxav/nvolt). Fork the repository, create a branch, run `make check`, and open a pull
request. Please follow the existing style and add tests for new functionality.

### Hooks

Run `scripts/setup-hooks.sh` once per clone (it sets `core.hooksPath=.githooks`). The pre-commit hook runs
`scripts/check-build-tags.sh --staged`: it does nothing unless Go files are staged, otherwise it checks gofmt and runs
`go vet` for every build-tag set the releases use (none, `pkcs11`, `pkcs11 tpm_embed`, the dev channel's extra dev tag
combinations, on linux/darwin/windows; `tpm_static` only where the wolf static archives exist). CI runs the same
script (`--all`) in the `build-tags` job.

### Running only some CI jobs

A manual run of `ci.yml` takes an input `only` (comma separated job groups, default `all` = the full matrix). For
example `gh workflow run ci.yml --ref <branch> -f only=native-windows` or `-f only=fast,build-tags`. An unknown name fails
the run.

| group | jobs |
| --- | --- |
| `fast` | `checks`, `unit`, `softhsm` (what the single "Build, vet, and test" job was) |
| `checks` | Checks (fixture tests, cgo-free builds, vet) |
| `unit` | Go tests (software build, rest and 1/4 .. 4/4): every package but `internal/cli`, and `internal/cli` in 4 shards |
| `softhsm` | Go tests (pkcs11 build, rest and 1/4 .. 4/4): the same split, `-tags pkcs11` against SoftHSM2 |
| `build-tags` | Build tags (gofmt + vet per tag set) |
| `native`, `native-windows`, `native-macos`, `native-linux-arm` | Go tests on that OS (rest and 1/3 .. 3/3) |
| `swtpm`, `tpm2`, `tpm-probe` | TPM tests on swtpm, tpm2-pkcs11 module on swtpm, Windows TPM probe |
| `android`, `android-emulator`, `ios`, `ios-ui` | the job of that name |
| `go` | `fast`, `build-tags`, `native`, `swtpm`, `tpm2`, `tpm-probe` |
| `mobile` | `android`, `android-emulator`, `ios`, `ios-ui` |

`scripts/go-test-shard.sh` runs one of those parts locally too, e.g. `scripts/go-test-shard.sh 2/4 -vet=off` or
`GO_TEST_TAGS=pkcs11 scripts/go-test-shard.sh rest -vet=off`.

## Links

nvolt (upstream, by iluxav):

- 🌐 [Website](https://nvolt.io)
- 💬 [Discussions](https://github.com/iluxav/nvolt/discussions)
- 📦 [Repository and releases](https://github.com/iluxav/nvolt)

This fork (pqvolt, by vanlid):

- 📖 [Documentation](https://pqvolt.github.io/pqvolt/docs.html)
- 🐛 [Issue Tracker](https://github.com/pqvolt/pqvolt/issues): problems with PKCS#11, hybrid keys or the apps go here
- 🔒 [Security policy](SECURITY.md)
- 📦 [Releases](https://github.com/pqvolt/pqvolt/releases)

## License

MIT License with Commons Clause, see [LICENSE](LICENSE). Copyright (c) 2025 nvolt.io; the fork's
changes are under the same license. The Commons Clause means you may not sell it, or a paid product or service whose value comes
mainly from it.
