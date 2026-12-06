# Plan B live check on the Mac mini (2026-12-05)

Live end-to-end run of the plan B CLI against the throwaway org vault
`vanlid/nvolt-test-vault`, branch `feat/hybrid-mobile-b` at `a59765a`.
The real `~/.nvolt`, `vanlid/secrets`, work repos and the YubiKey were not touched.

**Result: all plan B steps passed.** Six pre-existing (non plan B) issues
(F1-F6) were found. See "Findings" at the end.

## Setup

Binaries were built from the worktree into a temp bin dir:

```sh
L=<scratchpad>/live
zsh -lc "cd ~/dev/work/nvolt-b && go build -o $L/bin/nvolt ./cmd/nvolt && make nvolt-se && cp bin/nvolt-se $L/bin/"
# swiftc -swift-version 6 -O -o bin/nvolt-se tools/nvolt-se/main.swift
```

Each machine ran through a wrapper `nv A|B|C ...` with its own temp HOME.
The wrapper unsets every `NVOLT_*` variable and `WOLFPKCS11_TOKEN_PATH` (which
points at the real `~/.nvolt/pkcs11`) and sets these:

```sh
HOME=$L/home{A,B,C}
GIT_CONFIG_GLOBAL=/Users/willy/.gitconfig  GH_CONFIG_DIR=/Users/willy/.config/gh   # gh credential helper
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_0=git@github.com:
GIT_AUTHOR_NAME/EMAIL, GIT_COMMITTER_NAME/EMAIL = Willy Vanlid / vanlid@users.noreply.github.com
exec $L/bin/nvolt --no-color "$@"
```

Two wrapper settings were needed:
- `nvolt init --repo org/repo` always clones `git@github.com:org/repo.git` (SSH).
  A full `https://` URL is rejected by `git.GetRepoPath`. The `insteadOf` rewrite
  sends the clone over HTTPS with gh credentials.
- `~/.gitconfig` has no `user.name`/`user.email`. Without them, the first
  `nvolt init --repo` failed at the commit (see step A2).

Machines:
- A: `test-mac-se-U0Pokiq`, P-256 Secure Enclave key, PQ seed in the login keychain
- B: `test-mac-sw-VfN6c89`, software RSA key, then `machine upgrade` (software sealer)
- C: `test-mac-v1-rWiq8Fn`, software RSA key that is never upgraded (policy negative test)

## Machine A: Secure Enclave

### A1. `nv A machine init --key-type p256 --secure-enclave --name test-mac-se` (pass)

```
→ Creating a P-256 key in the Secure Enclave and an ML-KEM-768 seed in the login keychain
✓ Machine initialized (Secure Enclave, hybrid)
    Machine ID: test-mac-se-U0Pokiq
    Key type: p256 (Secure Enclave)
    PQ key: SHA256:EWkILaqy4FvhXIxNDBABw9Y4F+tI8GxcdFaudgxTTwI= (sealer keychain)
Add it to a vault with 'nvolt init' (or 'nvolt init --repo org/repo'), then ask a machine with access to run: nvolt machine grant test-mac-se-U0Pokiq -e <environment>
exit=0
```

- `$HOME/.nvolt/se/test-mac-se-U0Pokiq.key`: `-rw-------`, 284 bytes
- `$HOME/.nvolt/pq/test-mac-se-U0Pokiq.sealed`: `-rw-------`, 136 bytes
- `machine-info.json`: `key_type p256`, `key_source {source: secure-enclave, pq_sealer: keychain}`, `pq.alg ml-kem-768`
- `security find-generic-password -s nvolt-pq -a test-mac-se-U0Pokiq ~/Library/Keychains/login.keychain-db`
  finds `acct test-mac-se-U0Pokiq`, `svce nvolt-pq`. This confirms R5: the item
  goes to the real login keychain even with a temp HOME.

### A2. `nv A init --repo vanlid/nvolt-test-vault` (pass on retry)

On the first run the clone worked, then the commit failed because there was no git identity:

```
→ Cloning repository
✓ Repository cloned
→ Committing machine to repository
Error: failed to commit and push machine: failed to commit: git commit failed: exit status 128
Output: Author identity unknown
...
fatal: unable to auto-detect email address (got 'willy@MacMini.(none)')
```

The staged files were `machines/!requires-nvolt-hybrid.json` and
`machines/test-mac-se-U0Pokiq.json`, so the hybrid marker is written with the
first pq machine. With the identity env vars set, a re-run resumes cleanly:

```
✓ Repository already cloned
✓ Machine already registered in vault
→ Committing changes to repository
✓ Changes committed and pushed
```

Commit `aae82d1 Add machine test-mac-se-U0Pokiq to vault` adds the marker and the machine JSON.

### A3. `nv A push -k HELLO=world -p demo` (pass)

```
✓ Generated new master key
✓ Master key wrapped for machines with access
✓ Successfully pushed 1 secrets
✓ Changes committed and pushed
```

`demo/wrapped_keys/default/test-mac-se-U0Pokiq.json` contains
`"version": 2, "scheme": "hybrid-v1", "classical": {"alg": "p256-ecdh", ...}, "pq": {"alg": "ml-kem-768", ...}`.

### A4. `nv A pull -p demo` (pass)

```
✓ Decrypted 1 secrets from environment 'default'
Secrets:
HELLO=world
```

### A5. `nv A status` (pass, shows v2)

```
Policy: min_scheme v1
Machine Access
 Machine ID             Project    default
 test-mac-se-U0Pokiq    demo       v2
```

## Machine B: software, upgraded, granted by the SE machine

### B1. `nv B machine init --name test-mac-sw` and `nv B join vanlid/nvolt-test-vault` (pass)

```
✓ Machine initialized
    Machine ID: test-mac-sw-VfN6c89
✓ Repository cloned
✓ Machine committed and pushed
✓ Global vault initialized
```

### B2. `nv B pull -p demo` before grant (pass: refused as expected)

```
Error: failed to unwrap master key for project 'demo': access denied to 'default' environment: open .../demo/wrapped_keys/default/test-mac-sw-VfN6c89.json: no such file or directory
exit=1
```

### B3. `nv B machine upgrade`, run twice (pass)

```
→ Upgrading machine test-mac-sw-VfN6c89 to a hybrid (ML-KEM-768) key
✓ Upgraded in .../homeB/.nvolt/orgs/vanlid/nvolt-test-vault
✓ Machine test-mac-sw-VfN6c89 upgraded: pq SHA256:N0H3WKVwM+SOYh523gfl1DQQwN9PrDFn/A9+Gx4OxAk= (sealer software), 0 wrap(s) rewritten as v2
exit=0
# second run
✓ Machine test-mac-sw-VfN6c89 is already upgraded (pq SHA256:N0H3WKVwM+...=, sealer software); nothing to do
exit=0
```

Commit `ac7cae2 Upgrade machine test-mac-sw-VfN6c89 to hybrid (ML-KEM-768)`. The
sealed file `pq/test-mac-sw-VfN6c89.sealed` is 0600 and 107 bytes. The auto
sealer picked `software` (correct for an RSA software key).

### B4. `echo y | nv A machine grant test-mac-sw-VfN6c89 -p demo` (pass)

The grant asks for confirmation. Without stdin it prints `WARNING: Aborted` and
exits 0 (see Findings).

```
→ Loading master key
✓ Master key loaded
✓ Access granted to test-mac-sw-VfN6c89
✓ Changes committed and pushed
```

B's wrap has `"version": 2`, with `classical.alg rsa-oaep-sha256` and `pq.alg ml-kem-768`.

### B5. `nv B pull -p demo` (pass)

```
✓ Decrypted 1 secrets from environment 'default'
HELLO=world
```

`nv B status` shows both machines as `v2` on demo/default.

## Policy and rotate

### P1. `nv A vault policy` then `nv A vault policy --min-scheme hybrid` (pass)

```
min_scheme: v1
→ Pulling latest changes from repository
→ Committing and pushing changes to repository
✓ Vault policy set to min_scheme hybrid
exit=0
```

Commit `8ead4da Set vault policy min_scheme hybrid`.

### P2. `nv A rotate -p demo` (pass)

```
→ Preparing new master key for environment 'default'
✓ default: re-encrypted 1 secret(s), new key wrapped for 2 machine(s)
  • test-mac-se-U0Pokiq
  • test-mac-sw-VfN6c89
✓ Changes committed and pushed
Note: Other machines must pull to use the new key.
```

In commit `e8cf446`, `HELLO.enc.json` has a new `data` and `nonce`, so the
secret was re-encrypted.

### P3. Both machines read HELLO after rotate (pass)

`nv A pull -p demo` returns `HELLO=world` and `nv B pull -p demo` returns `HELLO=world`.

### P4. `nv B status` after rotate (pass)

```
Policy: min_scheme hybrid
 test-mac-se-U0Pokiq    demo       v2
 test-mac-sw-VfN6c89    demo       v2
```

## Extra checks

### X1. Grant to a non-upgraded machine is refused under the hybrid policy (pass)

```
nv C machine init --name test-mac-v1 ; nv C join vanlid/nvolt-test-vault      # ok
echo y | nv A machine grant test-mac-v1-rWiq8Fn -p demo
Error: cannot grant access: machine test-mac-v1-rWiq8Fn needs `nvolt machine upgrade` (vault policy: hybrid)
exit=1
```

### X2. `echo yes | nv A machine rm test-mac-v1-rWiq8Fn` (fail: pre-existing bug F1)

```
✓ Machine test-mac-v1-rWiq8Fn removed successfully
→ Committing and pushing changes to repository
Error: failed to commit and push changes: failed to add files: git add failed: exit status 128
Output: fatal: pathspec '.nvolt' did not match any files
exit=1
```

The local deletion was committed and pushed by hand with git as
`666e774 Remove machine: test-mac-v1-rWiq8Fn (manual commit, ...)`.

### X3. `nv A run -p demo -- /bin/sh -c 'echo "run: HELLO=$HELLO"'` with the SE machine (pass)

```
✓ Loaded 1 secrets from environment 'default'
run: HELLO=world
```

### X4. B pushes into the hybrid-policy vault, A reads it (pass)

`nv B push -k SECOND=two -p demo` reports `✓ Using existing master key` and
`✓ Successfully pushed 1 secrets`. `nv A pull -p demo` then returns
`HELLO=world` and `SECOND=two`.

### X5. `nv A vault verify` (fail: pre-existing, F3)

```
✓ Found 0 wrapped key(s) across all environments
✓ Found 0 secret(s) across 0 environment(s)
Errors (1):
  ✗ Vault structure invalid: required directory missing: .../nvolt-test-vault/secrets
exit=1
```

## Cleanup

```
security delete-generic-password -s nvolt-pq -a test-mac-se-U0Pokiq ~/Library/Keychains/login.keychain-db
password has been deleted.
```

- `security find-generic-password -s nvolt-pq -a <id>` reports "none" for all
  three test ids.
- `security dump-keychain ~/Library/Keychains/login.keychain-db | grep 'svce.*nvolt-pq'`
  returns no lines.
- No other keychain item was touched.

After the item is deleted, A's pull fails as expected with a clear message:

```
Error: ... hybrid: pq decapsulate: pq key: unseal .../pq/test-mac-se-U0Pokiq.sealed: keychain item nvolt-pq/test-mac-se-U0Pokiq not found in /Users/willy/Library/Keychains/login.keychain-db: keychain item not found
Make sure you have pushed secrets first
```

B can still pull `HELLO=world` and `SECOND=two`.

### Test vault state left behind

`vanlid/nvolt-test-vault` is on `main` at `a31e524`. There were no force-pushes; the history has 11 commits.

| Path | Content |
|---|---|
| `README.md` | original |
| `policy.json` | `min_scheme hybrid` |
| `machines/!requires-nvolt-hybrid.json` | hybrid marker |
| `machines/test-mac-se-U0Pokiq.json` | SE machine. Its keychain seed is deleted, so its v2 wrap can no longer be opened. |
| `machines/test-mac-sw-VfN6c89.json` | software machine. Its keys exist only in the scratchpad temp HOME. |
| `demo/keyinfo.json` | key info for demo |
| `demo/secrets/default/{HELLO,SECOND}.enc.json` | the test secrets |
| `demo/wrapped_keys/default/{test-mac-se-U0Pokiq,test-mac-sw-VfN6c89}.json` | both v2 |

To reset the vault for a future run, remove everything except `README.md`.
Because of the marker and the hybrid policy, any machine that later joins this
vault must be hybrid to be granted.

## Findings (all pre-existing, the same code on `origin/dist`, outside plan B scope; not fixed)

- **F1 (bug): `machine rm` and `machine add` cannot commit in an org vault.**
  `internal/cli/machine.go:343` (rm) and `:252` (add) call
  `git.CommitAndPush(repoPath, msg, ".nvolt")`. An org-vault clone has no
  `.nvolt` dir (machines live at the repo root), so `git add .nvolt` fails with
  `pathspec '.nvolt' did not match any files`. The file is deleted locally, but
  the change is never committed or pushed.

  In addition, `vault.RemoveMachineFromVault` (`internal/vault/machine.go:208`)
  only scans `paths.Secrets` of the root paths (project ""). In an org vault it
  therefore leaves the machine's wraps under `<project>/wrapped_keys/` in place.
  A fix should add `machines` plus each project's `wrapped_keys` (or `-A`) and
  walk the projects.
  *Fixed later in the plan B fix wave:* add/rm commit `machines/`, and rm also
  deletes the machine's wraps in every org project and commits them.
- **F2 (UX): confirmations exit 0 on abort.** `machine grant`/`machine rm`
  print `WARNING: Aborted` and exit 0 when stdin is empty or not `y`/`yes`. In
  scripts this hides that nothing happened.
- **F3 (bug): `vault verify` does not understand the org-vault layout.** It
  expects `<repo>/secrets` and reports 0 wraps and 0 secrets.
- **F4 (UX, minor):** `vault policy` with no flag does not pull, so B showed the
  stale `min_scheme: v1` right after A set hybrid. `status` and pull/push do pull.
- **F5 (UX, minor):** every unwrap error ends with the hint "Make sure you have
  pushed secrets first", even for a missing keychain item. The git pull step
  prints "Repository up to date" even when it fetched new commits.
- **F6 (setup):** `nvolt init --repo` accepts only `org/repo` (SSH clone).
  `https://github.com/org/repo` is rejected by `git.GetRepoPath`. It also needs
  a git identity. Both are documented in checklist item 5.

None of these block plan B. The plan B features worked live: SE init, the
keychain sealer, v2 push/grant/pull, the marker, upgrade idempotence, the
hybrid policy (set and enforced), rotate, status v2, and run.
