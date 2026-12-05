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

**GitHub-native, Zero-Trust CLI for managing encrypted environment variables**

[![Go Version](https://img.shields.io/github/go-mod/go-version/iluxav/nvolt)](https://golang.org/doc/devel/release.html)
[![Release](https://img.shields.io/github/v/release/vanlid/nvolt-pkcs11)](https://github.com/vanlid/nvolt-pkcs11/releases)
[![License](https://img.shields.io/github/license/iluxav/nvolt)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/iluxav/nvolt)](https://goreportcard.com/report/github.com/iluxav/nvolt)

[Website](https://nvolt.io) • [Documentation](https://nvolt.io/docs.html) • [Quick Start](#quick-start)

</div>

> **pqvolt** (formerly nvolt-pkcs11) is an unofficial fork of [nvolt](https://github.com/iluxav/nvolt), maintained by
> [vanlid](https://github.com/vanlid). It adds PKCS#11 hardware keys (TPM, YubiKey), hybrid
> post-quantum machine keys (RSA/P-256 + ML-KEM-768) and Android/iOS apps.
> nvolt itself is created by [iluxav](https://github.com/iluxav) ([nvolt.io](https://nvolt.io)).
> This fork is not affiliated with nvolt.io: please report problems with it
> [here](https://github.com/vanlid/nvolt-pkcs11/issues), not upstream.
>
> The command is `pqvolt`; every install also provides `nvolt` as an alias, so existing
> scripts and nvolt docs keep working. Vaults (`.nvolt/`, `~/.nvolt`) and `NVOLT_*`
> environment variables are unchanged (`PQVOLT_*` is accepted as an alias and wins).

**`pqvolt`** is a cryptographically enforced secret manager built entirely around Git and local files. No server, no login, no organization model - just Git, encryption, and per-machine keypairs.

## Features

- **Zero-Trust Architecture**: All encryption/decryption happens locally
- **No Backend**: All data lives in Git repositories
- **No Authentication**: Uses Git for access control
- **Cryptographically Enforced**: Access control through wrapped keys
- **Git-Native**: `.nvolt/` directories act as encrypted, committed `.env` replacements
- **Hardware-Key Support**: Back a machine identity with a YubiKey or other PKCS#11 token - the private key never leaves the device
- **$0/month**: Free forever, no usage limits

## Why nvolt?

| Feature                | nvolt    | HashiCorp Vault     | Doppler | git-crypt   | SOPS        |
| ---------------------- | -------- | ------------------- | ------- | ----------- | ----------- |
| **Monthly Cost**       | **free** | $$$                 | $$      | free        | free        |
| **Zero-Knowledge**     | ✅       | ⚠️ Self-hosted only | ❌      | ✅          | ✅          |
| **No Backend**         | ✅       | ❌                  | ❌      | ✅          | ✅          |
| **No Login/Auth**      | ✅       | ❌                  | ❌      | ✅          | ✅          |
| **Per-Machine Access** | ✅       | ✅                  | ✅      | ⚠️ GPG only | ⚠️ GPG only |
| **Environment-Based**  | ✅       | ✅                  | ✅      | ❌          | ❌          |
| **Multi-Project**      | ✅       | ✅                  | ✅      | ⚠️ Limited  | ⚠️ Limited  |

## Installation

### Quick Install (Recommended)

```bash
# macOS and Linux (also works in Git Bash on Windows) — installs the PKCS#11 build
curl -fsSL https://raw.githubusercontent.com/vanlid/nvolt-pkcs11/dist/install.sh | sh
```

Grabs the latest stable (`-p11`) release for your platform from GitHub Releases,
installs it as `pqvolt` and adds `nvolt` as an alias (a symlink; a copy on Windows).
Set `PQVOLT_TAG=dev` (or `NVOLT_TAG=dev`) to install the rolling development build instead,
and `PQVOLT_INSTALL_DIR` to install somewhere other than `/usr/local/bin`.

### Build from source

The PKCS#11 support lives on this fork, not the upstream module path, so
`go install …@latest` would just fetch plain upstream nvolt. Build from a clone
instead — `go install ./cmd/pqvolt` compiles the working tree by directory, so
the module path doesn't matter (`./cmd/nvolt` builds the same program under the
old name, as the `nvolt` alias):

```bash
git clone https://github.com/vanlid/nvolt-pkcs11.git
cd nvolt-pkcs11

# PKCS#11 (default): external hardware tokens (YubiKey/OpenSC) + external TPM
# modules (e.g. tpm2-pkcs11). cgo-free (purego); builds on Linux/Windows/macOS.
go install -tags pkcs11 ./cmd/pqvolt ./cmd/nvolt

# Software keys only, no PKCS#11 — fully static (matches pqvolt-*-no-pkcs11-static):
CGO_ENABLED=0 go install ./cmd/pqvolt ./cmd/nvolt

# PKCS#11 + the BUNDLED wolfPKCS11 TPM module (Linux/Windows):
make install-embedded

# Fully-static, TPM-only binary (Linux/musl, matches pqvolt-*-tpm-static):
make build-tpm    # needs prebuilt static archives — see build/pkcs11/README.md
```

Prefer no build? Download `pqvolt-<os>-<arch>` (Windows: `pqvolt-windows-<arch>.exe`,
also published as `nvolt-windows-<arch>.exe`) for your platform from the
[Releases](https://github.com/vanlid/nvolt-pkcs11/releases) page — see
[Which binary do I need?](#using-a-hardware-key-pkcs11) below.

## Quick Start

### Local Mode (Current Directory)

```bash
# Initialize vault in current directory
$ pqvolt init
✓ Machine keypair generated
✓ Vault initialized at .nvolt/

# Push secrets from .env file
$ pqvolt push -f .env
✓ Encrypted 12 secrets
✓ Secrets pushed to vault

# Pull and view secrets
$ pqvolt pull
API_KEY=abc123
DB_PASSWORD=secret

# Run a command with secrets loaded
$ pqvolt run npm start
✓ Loaded 12 secrets
🚀 Server running on port 3000
```

### Global Mode (Dedicated GitHub Repo)

```bash
# Initialize with a GitHub repository
pqvolt init --repo org/secrets-repo

# Push secrets to production environment
pqvolt push -f .env.production -e production

# Pull secrets from production
pqvolt pull -e production
```

## Use Cases

- 🚀 **Startups & Solo Developers**: No monthly costs, enterprise-grade security without the enterprise price tag
- 👥 **Small Teams**: Securely share secrets across laptops and CI/CD using tools you already know
- 🔒 **Security-Conscious Organizations**: Zero-Trust architecture with no single point of failure
- 🤖 **CI/CD Pipelines**: Grant servers access to specific environments, secrets loaded at runtime

## Commands

### `pqvolt init`

Initialize a new vault and generate machine keypair.

```bash
# Local mode (current directory)
pqvolt init

# Global mode (dedicated GitHub repo)
pqvolt init --repo org/secrets-repo
```

**Flags:**

- `--repo` - GitHub repository URL for global vault
- `--pkcs11` - Back this machine's identity with a PKCS#11 hardware token instead of a software keypair (see [Using a hardware key](#using-a-hardware-key-pkcs11))

---

### `pqvolt join`

Join an existing vault and register this machine.

```bash
# Local mode (vault in current directory)
pqvolt join

# Global mode (vault in GitHub repo)
pqvolt join org/secrets-repo
# or
pqvolt join --repo org/secrets-repo
```

**Flags:**

- `--repo` - GitHub repository URL for global vault
- `--pkcs11` - Back this machine's identity with a PKCS#11 hardware token instead of a software keypair (see [Using a hardware key](#using-a-hardware-key-pkcs11))

**Note:** After joining, you'll need someone with push access to grant your machine access to specific environments using `pqvolt machine grant <your-machine-id>`.

---

### `pqvolt push`

Encrypt and push secrets to the vault.

```bash
# From .env file
pqvolt push -f .env.production -e production

# Set individual secrets with -k flag
pqvolt push -k API_KEY=abc123 -k DB_PASSWORD=secret

# Multiple secrets with custom project name
pqvolt push -k API_KEY=abc123 -k DB_SECRET=xyz789 -p my-backend -e staging
```

**Flags:**

- `-f, --file` - Path to .env file
- `-k, --key` - Key=value pairs (can be specified multiple times)
- `-e, --env` - Environment name (default: "default")
- `-p, --project` - Project name (auto-detected if not specified)

---

### `pqvolt pull`

Decrypt and retrieve secrets from the vault.

```bash
# View secrets for default environment
pqvolt pull

# View secrets for specific environment
pqvolt pull -e production

# Write to .env file
pqvolt pull -e production > .env.local
```

**Flags:**

- `-e, --env` - Environment name (default: "default")
- `-p, --project` - Project name (auto-detected if not specified)

---

### `pqvolt run`

Run a command with decrypted secrets loaded as environment variables.

```bash
# Run development server
pqvolt run npm start

# Run with specific environment
pqvolt run -e production npm start

# Run arbitrary commands
pqvolt run python app.py
```

**Flags:**

- `-e, --env` - Environment name (default: "default")
- `-c, --command` - Command to run

---

### `pqvolt machine add`

Generate a new keypair for CI or another device.

```bash
pqvolt machine add ci-server
pqvolt machine add alice-laptop
```

---

### `pqvolt machine grant`

Grant a machine access to decrypt secrets in an environment.

```bash
# Grant access to default environment
pqvolt machine grant ci-server

# Grant access to specific environment
pqvolt machine grant ci-server -e production

# Grant access with project and environment
pqvolt machine grant alice-laptop -p myproject -e staging
```

**Flags:**

- `-e, --env` - Environment name (default: "default")
- `-p, --project` - Project name (auto-detected if not specified)

---

### `pqvolt machine rm`

Revoke machine access and re-wrap master keys.

```bash
pqvolt machine rm old-laptop
```

---

### `pqvolt machine forget`

Delete what this computer holds of a machine identity's keys, so a key that left the vault (`machine rm`), was moved (`rebind`) or was replaced (post-quantum key rotation) cannot open old wraps from the vault's git history. Local only: vaults are not changed.

```bash
pqvolt machine forget old-laptop-3f2a1b   # an identity that is no longer in any vault
pqvolt machine forget --retired           # only what this computer's identity no longer uses
```

- Deletes: the machine's key pair and post-quantum sealing keys on a TPM or SoftHSM-type PKCS#11 token (`C_DestroyObject`, only if the key has the machine's public key), its macOS keychain item and Secure Enclave key, `~/.nvolt/pq/<id>.sealed` (and `.prev`/`.new`), pqvolt's own `~/.nvolt/private_key.pem` copy, and `machine-info.json` if it is this computer's identity.
- Never touched: YubiKey/PIV slots (only pqvolt's reference goes; the slot is yours to manage with `ykman`), an SSH key file referenced with `--privkey`, a FIDO2 credential, token store backups (`~/.nvolt/pkcs11.backup-*`, listed).
- Refused while the machine is still in `./.nvolt` or an org vault under `~/.nvolt/orgs/` (local clones: `git pull` them if in doubt), unless `--force`. It lists exactly what it deletes and asks; `--yes` for scripts (required without a terminal).
- `--retired`: the old backing a `rebind` left (the token copy after `rebind --software`, the software copy after `rebind --pkcs11`) and the leftovers of an unfinished post-quantum key rotation. `rebind`, `machine upgrade --rotate-pq` and `machine rm` offer it when there is something to delete (asked with pin mode `prompt`; `env`/`none` print the command). Token copies from rebinds made before this release were not recorded: delete them with the token's own tools.

---

### `pqvolt vault show`

Display vault information and machine access.

```bash
pqvolt vault show
```

---

### `pqvolt vault verify`

Verify integrity of encrypted files and keys.

```bash
pqvolt vault verify
```

---

### `pqvolt sync`

Re-wrap or rotate master keys.

```bash
# Re-wrap keys for all machines
pqvolt sync

# Rotate master key
pqvolt sync --rotate
```

**Flags:**

- `--rotate` - Rotate the master encryption key

---

### `pqvolt pkcs11`

Discover and use RSA keys stored on a PKCS#11 hardware token (YubiKey, SoftHSM, etc.).

```bash
# List RSA keys visible on the token
pqvolt pkcs11 list

# Enroll an on-card key as a *new* machine's identity (fresh init/join):
# with no flags, this walks you through picking a token and key;
# or name the key directly with --pkcs11-uri:
pqvolt init --pkcs11 --pkcs11-uri 'pkcs11:token=my-yubikey;id=%01;type=private'

# Already have a machine? Swap its existing identity onto the same
# key's hardware/software backing with `pqvolt rebind` instead:
pqvolt rebind --pkcs11 --pkcs11-uri 'pkcs11:token=my-yubikey;id=%01;type=private'

# Generate a new RSA keypair on the token (--id auto-assigns; --label defaults to nvolt)
pqvolt pkcs11 generate --token my-yubikey

# Import an existing RSA private key (PKCS#1 or PKCS#8) onto the token
pqvolt pkcs11 import --token my-yubikey --privkey key.pem
```

**Flags:**

- `--pkcs11-module` - Path to the PKCS#11 module (`.so` on Linux/macOS, `.dll` on Windows). Optional: nvolt autodetects common OpenSC/YubiKey locations, so you only need this (or `NVOLT_PKCS11_MODULE`) to override
- `--pkcs11-uri` - PKCS#11 URI of the RSA key to enroll (required for `init/join --pkcs11` and `rebind --pkcs11` when not picked interactively)
- `--pkcs11-pin-mode` - How to obtain the PIN: `prompt`, `env`, or `none` (default: `prompt`)

## Using a hardware key (PKCS#11)

nvolt can keep this machine's private key on a hardware token (like a YubiKey) instead of in a file. The key is created on the device and never leaves it — nvolt only sees the public key, and the token itself does the decryption.

**Which binary do I need?** This fork's default release binary — `pqvolt-<os>-<arch>` on the [Releases](https://github.com/vanlid/nvolt-pkcs11/releases) page — **is** the PKCS#11 build, so on every platform you have hardware/TPM support out of the box. The three variants:

- **`pqvolt-<os>-<arch>` (default)** — PKCS#11: hardware tokens (YubiKey, OpenSC) plus, on Linux/Windows, a **bundled** TPM module. cgo-free, so it's cross-platform (Linux, Windows, macOS). From a clone, `go install -tags pkcs11 ./cmd/pqvolt ./cmd/nvolt` gets PKCS#11 for external tokens/modules but *not* the bundled TPM module — download this release, or run `make install-embedded`, for that.
- **`pqvolt-linux-<arch>-no-pkcs11-static`** — software keys only, minimal pure-Go fully-static binary (Alpine/scratch/musl containers). No PKCS#11. Linux only. From a clone, `CGO_ENABLED=0 go install ./cmd/pqvolt ./cmd/nvolt` reproduces this exact static binary (a plain build is **dynamically linked**); the upstream `install.nvolt.io` script ships an equivalent software-only binary. (`-tpm-static` is a functional superset but links the wolfSSL/wolfTPM C stack; this is the small pure-Go build.)
- **`pqvolt-linux-<arch>-tpm-static`** — TPM only, fully static with wolfPKCS11 linked in (`-tags tpm_static`). Linux only; built from a clone with `make build-tpm` (needs prebuilt wolfPKCS11 static archives).

See [`build/pkcs11/README.md`](build/pkcs11/README.md#build-variants) for the full variant matrix and per-platform details.

A typical setup looks like this:

```bash
pqvolt pkcs11 list      # show the tokens and keys nvolt can find
pqvolt init --pkcs11    # pick one and make it this machine's identity
pqvolt push             # push/pull/run then work as usual — the token unwraps your secrets
```

**Finding the module.** nvolt talks to the token through a PKCS#11 module — a `.so` file on Linux/macOS or a `.dll` on Windows, installed by OpenSC or your YubiKey software. nvolt checks the common install locations automatically, so you usually don't pass anything. If it can't find yours, point it at the file:

- Linux/macOS: `--pkcs11-module /path/to/opensc-pkcs11.so`
- Windows: `--pkcs11-module "C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"`

Or set `NVOLT_PKCS11_MODULE` once in your shell profile so you never type it again.

**Nothing shows up?** You need OpenSC (or your YubiKey vendor's tools) installed so a module exists on the machine:

- Linux (Debian/Ubuntu): `sudo apt install opensc pcscd` — `pcscd` is the service that lets the system see the card
- macOS: `brew install opensc`
- Windows: install OpenSC from its [releases page](https://github.com/OpenSC/OpenSC/releases), or run `winget install OpenSC.OpenSC`

Then plug in the token and run `pqvolt pkcs11 list` again. (`pkcs11-tool --list-slots`, which comes with OpenSC, is a quick way to confirm the card is detected at all.)

**YubiKey: change the factory PIN, PUK and management key.** A new YubiKey's PIV application ships with well-known defaults. Change them once with `ykman piv access change-pin`, `ykman piv access change-puk` and `ykman piv access change-management-key --generate --protect`. That is the device owner's job: pqvolt never checks or changes them.

**Entering your PIN.** By default nvolt asks for the token PIN and hides it as you type. For automation, use `--pkcs11-pin-mode env` to read it from `NVOLT_PKCS11_PIN`, or `--pkcs11-pin-mode none` for tokens that don't require a PIN.

### Using the built-in TPM module

This fork's default binary ships a self-contained wolfPKCS11 module backed by your machine's TPM — no OpenSC or external module needed. Select it with `--pkcs11-module embedded`; its token label is `wolfPKCS11`, and a blank token is auto-initialized on the first `generate`/`import`.

```bash
# Auto-inits the blank token, picks id 01, and prints the next-step command
pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11

pqvolt init --pkcs11 --pkcs11-module embedded --pkcs11-uri 'pkcs11:token=wolfPKCS11;id=%01;type=private'
pqvolt push -k KEY=value && pqvolt pull
```

`pqvolt pkcs11 import --pkcs11-module embedded --token wolfPKCS11 --privkey key.pem` imports an existing key the same way (PKCS#1 or PKCS#8).

**PIN checked by the TPM (rc2).** The built-in module keeps the token's storage key as a TPM-sealed object whose authorization is your PIN: the TPM checks the PIN and counts wrong ones toward its dictionary-attack lockout (on Windows the OS sets the limits; the lockout is TPM-wide and can also delay other TPM-PIN users such as Windows Hello). A copy of `~/.nvolt/pkcs11` is useless on another computer, even with the PIN. `pqvolt pkcs11 list` shows "Protection: TPM-bound, PIN checked by TPM". With `--pkcs11-pin-mode none` the token is set up with an empty PIN: still bound to this machine (protects against copying, not against someone using this computer). Change the PIN with `pqvolt pkcs11 set-pin` (asks for the current and the new PIN).

**Upgrading a TPM token from p11/rc1.** The first rc2 command that logs into an older token store migrates it: it copies the store to `~/.nvolt/pkcs11.backup-pre-tpmseal-<date>`, re-keys it into the TPM-sealed scheme and prints one line. With `pin_mode prompt` it offers a new PIN (Enter keeps the current one); `env`/`none` never ask (use `--new-pin` or `pqvolt pkcs11 set-pin` later). The backup has the old, weaker protection and is deleted after the first successful vault decrypt (`--keep-backup` or `NVOLT_KEEP_TOKEN_BACKUP=1` keep it; on an SSD a deleted folder is not guaranteed to be erased physically). Older pqvolt/nvolt binaries cannot use the migrated token. Copies of the token store made before the migration (File History, OneDrive, disk images) keep the old protection forever, so a new PIN is recommended. What a new PIN does NOT do: an old copy of the token store opens with the OLD PIN on the same computer (same TPM), and that copy still holds the same TPM machine key (RSA/EC, never rotated by the migration) and, on a hybrid machine whose post-quantum key was not rotated, the same AES sealing key; so it still opens the current wraps there. Only `pqvolt machine upgrade --rotate-pq` (new sealing key and pq key) plus a new machine key (`pqvolt rebind`) and `pqvolt rotate` of the environments take that away; delete old copies of `~/.nvolt` where you can. On a hybrid machine whose post-quantum seed is sealed on the token, the migration also rotates the post-quantum key (new sealing key and new ML-KEM key, published in `./.nvolt` and the org vaults under `~/.nvolt/orgs/`; `pin_mode prompt` asks, `env`/`none` need `--rotate-pq`). Other vaults keep the old key: run `pqvolt machine upgrade --republish-pq` there and ask a machine with access to `pqvolt machine grant <id> -e <env>`. Old wraps in vault git history still open with the old key for someone holding an old store copy and the old PIN: run `pqvolt rotate` in those environments to protect future values.

**tpm2-pkcs11 instead of the built-in module (Linux).** The tpm2-software project's module also checks the PIN in the TPM. It needs a resource manager (`tpm2-abrmd`, or the kernel's `/dev/tpmrm0`) and a token made with `tpm2_ptool`; then use `--pkcs11-module /usr/lib/<triple>/libtpm2_pkcs11.so.1` with an RSA key (`pqvolt pkcs11 generate ... --key-type rsa2048`). It has no AES-GCM and no ECDH: EC keys and the tpm sealer do not work with it, so such a machine stays classical (v1) unless it has another sealer. Set `TPM2_PKCS11_LOG_LEVEL=0` to silence its "Mechanism not supported" log lines. CI tests it on swtpm (`scripts/tpm2pkcs11-test.sh`).

Older builds (up to and including v1.0.25.2-rc1) failed TPM operations intermittently (`CKR_ENCRYPTED_DATA_INVALID` on decrypt, `CKR_FUNCTION_FAILED` on key generation, `CKR_DEVICE_ERROR` on login). That was an nvolt bug, not the TPM: the built-in module keeps its active TPM context per OS thread, and nvolt called it from varying threads. nvolt now makes every call into a PKCS#11 module from one dedicated thread. A failure that still occurs is a real TPM or token error.

## Security

nvolt uses industry-standard cryptography to protect your secrets:

- **Encryption**: AES-256-GCM for secret encryption
- **Key Wrapping**: RSA-4096 for wrapping master keys
- **Local-Only**: All cryptographic operations happen on your machine
- **Audit Trail**: Every change is tracked in Git history
- **Zero-Knowledge**: nvolt never sees your plaintext secrets

### Reporting Vulnerabilities

For this fork (pqvolt), report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/vanlid/nvolt-pkcs11/security/advisories/new),
not upstream. See [SECURITY.md](SECURITY.md) for what to include, supported versions and scope.

## Development

```bash
# Install dependencies
make deps

# Format code
make fmt

# Run linter
make lint

# Run tests
make test

# Build binary (bin/pqvolt + bin/nvolt alias symlink)
make build

# Run all checks
make check
```

## Project Structure

```
nvolt/
├── cmd/pqvolt/         # Main entry point (cmd/nvolt: same program, old name)
├── internal/
│   ├── cli/            # CLI commands
│   ├── crypto/         # Cryptographic operations
│   ├── vault/          # Vault management
│   ├── keyprovider/    # Machine key source: software key or PKCS#11 token
│   ├── pkcs11/         # PKCS#11 (Cryptoki) client — compiled under the `pkcs11` build tag
│   ├── git/            # Git operations
│   └── config/         # Configuration management
└── pkg/
    └── types/          # Shared types
```

## Documentation

- 📖 [Full Documentation](https://nvolt.io/docs.html) - Complete guide with examples
- 📋 [TASKS.md](TASKS.md) - Development progress tracking

## Contributing

Contributions to this fork are welcome here; changes that belong in nvolt itself are best
proposed to [upstream](https://github.com/iluxav/nvolt). Here's how you can help:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run `make check` to ensure tests pass
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

Please ensure your code follows the existing style and includes tests for new functionality.

## Links

nvolt (upstream, by iluxav):

- 🌐 [Website](https://nvolt.io)
- 📖 [Documentation](https://nvolt.io/docs.html)
- 💬 [Discussions](https://github.com/iluxav/nvolt/discussions)
- 📦 [Repository and releases](https://github.com/iluxav/nvolt)

This fork (nvolt-pkcs11, by vanlid):

- 🐛 [Issue Tracker](https://github.com/vanlid/nvolt-pkcs11/issues): problems with PKCS#11, hybrid keys or the apps go here
- 📦 [Releases](https://github.com/vanlid/nvolt-pkcs11/releases)

## Status

nvolt is in **active development** upstream ([releases](https://github.com/iluxav/nvolt/releases)).
This fork's releases are tagged `-p11` (see [Releases](https://github.com/vanlid/nvolt-pkcs11/releases)).

## License

MIT License with Commons Clause, see [LICENSE](LICENSE). Copyright (c) 2025 nvolt.io; the fork's
changes are under the same license. The Commons Clause means you may not sell it, or a paid product or service whose value comes
mainly from it.

---

<div align="center">

**Built with ❤️ for developers who value security and simplicity**

Star ⭐ this repo if you find nvolt useful!

</div>
