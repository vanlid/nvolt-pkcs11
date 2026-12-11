# Embedded wolfPKCS11 module

## Build variants

pqvolt ships as three build-tag-selected variants. `internal/pkcs11` (and
therefore `purego`, which needs `dlopen`/`LoadLibrary`) is compiled in only
under `pkcs11` or `tpm_static` — the default build never imports it.

| Variant | Build tag(s) | `CGO_ENABLED` | Static binary? | Software keys | External tokens (OpenSC/YubiKey) | TPM (wolfPKCS11) | How to build |
|---|---|---|---|---|---|---|---|
| **default** | *(none)* | `0` | Yes (Linux: fully static, `ldd` → "not a dynamic executable") | Yes | No — PKCS#11 code is stubbed out entirely | No | `make build` · `go install github.com/iluxav/nvolt/cmd/pqvolt@latest` |
| **pkcs11** | `pkcs11` (add `tpm_embed` for the bundled TPM module) | `0` | No — `purego` requires a dynamic ELF/PE/Mach-O to `dlopen`/`LoadLibrary` | Yes | Yes | Yes, if built with `tpm_embed` (needs `make module` first; Linux/Windows only, no TPM on darwin) | `go install -tags pkcs11 github.com/iluxav/nvolt/cmd/pqvolt@latest` · `make build-pkcs11` (add `tpm_embed` for the TPM module) |
| **pqvolt-tpm-static** | `tpm_static` | `1` (musl) | Yes — fully static, wolfPKCS11 linked in directly (no `dlopen`) | Yes | No — this loader only exposes the linked-in TPM module | Yes | `make build-tpm` (Linux only; needs prebuilt static archives, not `go install`-able) → binary `pqvolt-tpm-static` |

`pkcs11` and `tpm_static` are mutually exclusive; building with both
tags fails to compile (`internal/pkcs11/tags_guard.go`).

### Per-platform reachability

| Platform | Fully-static build possible? | Dynamic `-tags pkcs11` reaches | Fully-static TPM (`pqvolt-tpm-static`) |
|---|---|---|---|
| **Linux** | Yes — the default build (`CGO_ENABLED=0`, no tags) is fully static | External tokens (OpenSC/YubiKey) + TPM (with `tpm_embed`) | Yes — `tpm_static`/musl, TPM only |
| **Windows** | N/A — no fully-static concept; `LoadLibrary` is always available, so there's no static/dlopen tension to resolve | External tokens + TPM (with `tpm_embed`) | Not built — unnecessary, the dynamic build already reaches everything |
| **macOS** | N/A — dyld can't statically link libSystem, so there's no fully-static build at all | External tokens only | Not built — macOS has no TPM 2.0 (Secure Enclave is ECC-only, not a PKCS#11 provider) |

### Hard rules

- **"Static ⟹ can't `dlopen`" is a Linux-only law.** It's the reason PKCS#11
  is opt-in behind a build tag there. Windows (`LoadLibrary` always available)
  and macOS (dyld always available; can't statically link libSystem in the
  first place) have no such tension — their `-tags pkcs11` dynamic build
  reaches every provider, and there is no static-TPM or static-OpenSC variant
  to build for either OS.
- **macOS has no TPM.** The Secure Enclave is ECC-only and is not a PKCS#11
  provider, so there is no wolfPKCS11/TPM binary for darwin at all — only the
  dynamic `-tags pkcs11` build, for external tokens.
- **External tokens (OpenSC/YubiKey) are always the dynamic `-tags pkcs11`
  path.** They are never statically linked; static linking is exclusive to
  the wolfPKCS11-only `pqvolt-tpm-static` flavor.

pqvolt can talk to a TPM 2.0 through [wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11),
which routes PKCS#11 key operations down to the chip via
[wolfTPM](https://github.com/wolfSSL/wolfTPM). `build-module.sh` compiles wolfSSL,
wolfTPM and wolfPKCS11 into a **single self-contained shared library** (~1.1 MB,
depends only on libc) that pqvolt embeds and loads at runtime.

## The stack

```
pqvolt ─PKCS#11 (dlopen)──▶ libwolfpkcs11.so ──wolfTPM──▶ TPM 2.0
                            (wolfSSL + wolfTPM statically linked in)
```

pqvolt itself stays cgo-free: it `dlopen`s the module via `purego`, exactly as it
loads OpenSC/YubiKey modules. The only difference is that this module is carried
*inside* the pqvolt binary and extracted on demand (see "How pqvolt uses it").

## Building the module

```bash
# Native build for the current OS/arch. Defaults to the hardware TPM interface
# (devtpm on Linux, winapi on Windows) and writes to the //go:embed path.
build/pkcs11/build-module.sh

# CI / no hardware: build against the software TPM simulator interface.
TPM_INTERFACE=swtpm build/pkcs11/build-module.sh

# Custom output location:
build/pkcs11/build-module.sh /tmp/libwolfpkcs11.so
```

Requires: `gcc`, `make`, `autoconf`, `automake`, `libtool`, `git`.

Pinned upstream versions (`versions.env`; the top of `build-module.sh` holds the same set as fallback):

| Component  | Tag              |
|------------|------------------|
| wolfSSL    | `v5.9.4-stable`  |
| wolfTPM    | `v4.2.0`         |
| wolfPKCS11 | `v2.2.0-stable`  |

### Why these build flags

- **wolfSSL `--enable-singlethreaded`** — removes the `pthread_*` references from
  the static archive. Without it, wolfTPM's and wolfPKCS11's autoconf link tests
  (`… conftest.c -lpthread -lwolfssl`) fail: with static libs the linker drops
  `-lpthread` before it reaches `-lwolfssl`, so `pthread_create` goes unresolved
  and configure wrongly reports "wolfSSL not found."
- **`--enable-cryptocb`** — the crypto-callback hook wolfPKCS11 uses to offload
  RSA/ECC to the TPM instead of computing in software.
- **`-fPIC` on the static deps** — so wolfSSL/wolfTPM archives can be linked into
  a shared object.
- **`--disable-dh`** — the TPM supports only RSA and ECC (no DH), which is all
  pqvolt needs.
- **`--with-wolfcrypt=$PREFIX`** — points wolfTPM/wolfPKCS11 at our local wolfSSL
  install instead of a system copy.
- **`WOLFTPM_NO_ACTIVE_THREAD_LS`** (wolfTPM and wolfPKCS11, both build paths) —
  single-threaded wolfTPM otherwise keeps its active TPM context in a
  thread-local (`gActiveTPM` in `src/tpm2.c`), so a PKCS#11 call made on a
  different OS thread than `C_Initialize` finds no context: `TPM2_Load` fails
  with -173 (`BAD_FUNC_ARG`) and wolfPKCS11 reports `CKR_ENCRYPTED_DATA_INVALID`
  (decrypt), `CKR_FUNCTION_FAILED` (keygen) or `CKR_DEVICE_ERROR` (login). This
  was the intermittent Windows "TPM flakiness" up to v1.0.25.2-rc1, first
  blamed on the AMD fTPM; it was pqvolt calling the module from varying Go
  threads. The fix is in pqvolt (`internal/pkcs11/worker.go`: every call into a
  module runs on one OS-thread-locked goroutine, so calls stay serialised on one
  thread); this define makes the context process-wide as a second line of
  defence. The module is still single-threaded: callers must serialise calls.

## How pqvolt uses it

The module is embedded behind a build tag so ordinary builds never need the
binary blob:

```bash
# 1. Produce the module at the embed path (internal/pkcs11/dist/module.bin):
build/pkcs11/build-module.sh

# 2. Build pqvolt WITH the embedded module:
go build -tags "pkcs11 tpm_embed" -o pqvolt ./cmd/pqvolt
#   or: make build-embedded
```

- **Default builds** (`go build ./...`, CI, `go test`) use a stub — no blob
  required, binary stays lean, everything stays cgo-free.
- **`-tags "pkcs11 tpm_embed"`** compiles the ~1.1 MB module into the binary.

When compiled in, the built-in module appears as a **discovered option** like any
external one — `DetectModules` lists it, so `pqvolt pkcs11 list` (and the enroll
selection) show it with no flag:

```
wolfPKCS11 (built-in, TPM)
    Path: embedded
    Source: embedded
```

It is listed last, so a plugged-in token or p11-kit proxy stays the default; on a
machine with nothing else installed it becomes the sole default. You can also
select it explicitly by path — the value is the sentinel **`embedded`**:

```bash
pqvolt pkcs11 list --pkcs11-module embedded
NVOLT_PKCS11_MODULE=embedded pqvolt init --pkcs11   # or PQVOLT_PKCS11_MODULE
```

`embedded` behaves as a real module path everywhere: `Open` materializes it to a
content-addressed file under the user cache dir (`~/.cache/nvolt/` on Linux) and
`dlopen`s that. Extraction is lazy (only when the module is actually opened —
never at startup, never for software-key or non-PKCS#11 commands) and idempotent
(the hash-named file is reused across calls and processes). A machine whose
`key_source.module` is `"embedded"` therefore carries no absolute path — it just
means "use pqvolt's built-in module."

## `dist/module.bin`

The embed target `internal/pkcs11/dist/module.bin` is **git-ignored** — it is a
build artifact, produced by this script, consumed by `//go:embed`. Release
pipelines run the script per platform/arch before building with the tag.

## Security automation and the 60-day rule

- `.github/workflows/govulncheck.yml` scans the Go code (default tags, `-tags pkcs11`,
  `./pkg/mobile/...`) on push/PR and weekly. Weekly findings open or update one
  `security` issue; a clean weekly run closes it.
- `.github/workflows/track-releases.yml` opens a PR into `develop` when a wolf pin on
  `develop` is behind. When the new wolfSSL/wolfTPM/wolfPKCS11 release notes have a
  "Vulnerabilities" section with CVE ids, the PR is titled `SECURITY: ...` and labelled
  `security`, its body starts with `Security-relevant: yes (CVEs listed below)` and copies
  the section, and an issue (label `security`) links the PR so it notifies
  (`.github/scripts/wolf-vulns.sh`, test `build/pkcs11/test-wolf-vulns.sh`, fixtures in
  `build/pkcs11/testdata/`; push + PR: `.github/scripts/wolf-bump-pr.sh`, test
  `.github/scripts/test-wolf-bump-pr.sh`). A leftover `ci-bump-wolf-pins-*` branch without
  a PR is force-updated and reused; a closed PR is respected (no new PR, a notice).
- Dependabot (`.github/dependabot.yml`, 25.3): weekly grouped version-update PRs into
  `develop` for GitHub Actions and the Android Gradle build. Security-fix PRs stay enabled in
  the repo settings (those target the default branch). It does not cover Go modules
  (govulncheck + eol-watch) or the wolf C libraries (track-releases).

**GitHub disables scheduled workflows after 60 days without repository activity on the
default branch** (this is how `track-releases` got disabled). That applies to all cron
workflows here (`track-releases`, `govulncheck`, `eol-watch`).

Mitigation (ruling, zero noise): do not add a keepalive job (a scheduled workflow cannot
keep itself alive, and a commit-making one is noise). Instead:
- Any push/merge to `dist` counts as activity, so merging rc2 into `dist` and normal
  releases restart the clock.
- If a scheduled workflow was disabled, re-arm it with
  `gh workflow enable track-releases.yml` (likewise `govulncheck.yml`, `eol-watch.yml`)
  and optionally run it once with `gh workflow run`.
- GitHub emails the repo owner shortly before it disables a schedule; treat that mail as
  the cue.
