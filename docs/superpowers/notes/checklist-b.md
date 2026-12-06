# Plan B — user checklist

Items only the user can do (or confirm) on the Mac mini. Commands assume a
login shell (`zsh -lc` sets DEVELOPER_DIR, GOCACHE, ...).

## 1. Build and install the Secure Enclave helper

```sh
cd ~/dev/work/nvolt-b && make pqvolt-se
cp bin/pqvolt-se "$(dirname "$(command -v pqvolt)")/"
```

Expected: `swiftc -swift-version 6 -O -o bin/pqvolt-se tools/pqvolt-se/main.swift`,
no warnings. `pqvolt-se version` prints `{"version":"1"}`. nvolt looks for the
helper next to its own executable, then in PATH (`NVOLT_SE_HELPER` overrides).
Without it, `pqvolt machine init --key-type p256 --secure-enclave` stops with
`Secure Enclave helper pqvolt-se not found (...; the old name nvolt-se is accepted too): build it with `make pqvolt-se` ...`.
(An already installed `nvolt-se` from rc1 keeps working: pqvolt looks for `pqvolt-se` first, then `nvolt-se`.)

## 2. Integration tests (Secure Enclave + login keychain)

Ran green unattended on 2026-12-04 (Task 4). Re-run after changes:

```sh
zsh -lc 'cd ~/dev/work/nvolt-b && make pqvolt-se && go test -tags integration -v -run "SecureEnclave|KeychainSealerRoundTrip|InitSecureEnclaveMachineLive" ./internal/keyprovider/'
```

Expected:

```
--- PASS: TestSecureEnclaveECDHMatchesSoftware
--- PASS: TestKeychainSealerRoundTrip
--- PASS: TestInitSecureEnclaveMachineLive
ok   github.com/iluxav/nvolt/internal/keyprovider
```

Keychain items use service `nvolt-pq-test` and are deleted by the tests.
Check nothing is left: `security dump-keychain ~/Library/Keychains/login.keychain-db | grep -c nvolt-pq-test` → `0`.

## 3. CLI smoke test with the real service name (not run unattended)

Writes one item `nvolt-pq` / `<test machine id>` to the login keychain; the
last command deletes it. Real `~/.nvolt` is not touched (temp HOME).

```sh
T=$(mktemp -d); mkdir -p "$T/bin" "$T/proj"
cd ~/dev/work/nvolt-b && go build -o "$T/bin/pqvolt" ./cmd/pqvolt && cp bin/pqvolt-se "$T/bin/"
cd "$T/proj"
HOME="$T" NVOLT_CONFIG= "$T/bin/pqvolt" machine init --key-type p256 --secure-enclave --name smoke
HOME="$T" NVOLT_CONFIG= "$T/bin/pqvolt" init
HOME="$T" NVOLT_CONFIG= "$T/bin/pqvolt" push -k A=1
HOME="$T" NVOLT_CONFIG= "$T/bin/pqvolt" pull
ID=$(sed -n 's/.*"id": "\(.*\)".*/\1/p' "$T/.nvolt/machines/machine-info.json" | head -1)
security delete-generic-password -s nvolt-pq -a "$ID" ~/Library/Keychains/login.keychain-db >/dev/null && echo deleted
```

Expected: `Machine initialized (Secure Enclave, hybrid)` with `Key type p256
(Secure Enclave)`; `ls -l $T/.nvolt/se` shows one 284-byte `-rw-------` blob;
`.nvolt/machines/!requires-nvolt-hybrid.json` exists in `$T/proj`; `pull`
prints `A=1`; `.nvolt/wrapped_keys/default/<id>.json` has `"version": 2` and
`"alg": "p256-ecdh"`; last line `deleted`.

## 4. Locked keychain over ssh (optional confirmation)

From another machine: `ssh mac-mini` (keychain locked in that session), then
in a vault where this machine holds a v2 wrap:

```sh
pqvolt pull
```

Expected, exit status 1:

```
Error: login keychain is locked (ssh session?) — run: security unlock-keychain ~/Library/Keychains/login.keychain-db
```

A pull of an environment where this machine only holds a v1 wrap must still
work (the keychain is only read for v2 wraps).

## 5. Org-vault live check (ran unattended 2026-12-05, all plan B steps green)

Full log: `docs/superpowers/notes/2026-12-B-live-check.md`. Nothing for you to
do unless you want to re-run it. Two setup facts you need for any temp-HOME
run against GitHub:

- `pqvolt init --repo` / `pqvolt join` accept only `org/repo` and clone over SSH
  (`git@github.com:`). A full `https://` URL is rejected. With a temp HOME, use
  HTTPS via gh credentials:
  `GIT_CONFIG_GLOBAL=~/.gitconfig GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_0=git@github.com:`
- `~/.gitconfig` has no `user.name`/`user.email`, so nvolt's auto-commit fails
  with `Author identity unknown`. Set `GIT_AUTHOR_NAME/EMAIL` and
  `GIT_COMMITTER_NAME/EMAIL` for the run (or add an identity to ~/.gitconfig).

To confirm the run left nothing in the keychain:
`security dump-keychain ~/Library/Keychains/login.keychain-db | grep -c '"svce"<blob>="nvolt-pq"'` → `0`.
(Only true while the real `~/.nvolt` machine has no keychain sealer. Once you
run `pqvolt machine upgrade` on your real identity with the keychain sealer,
expect exactly your own machine id.)

The test vault `vanlid/nvolt-test-vault` now holds test data: policy hybrid,
marker, 2 test machines, project `demo`. Reset it by removing everything
except README.md if you want a clean slate.

Pre-existing issues found (not plan B): `pqvolt machine rm`/`machine add` in an
org vault failed at `git add .nvolt`, and rm left project wraps in place (both
fixed in the plan B fix wave); `vault verify` does not understand org vaults;
aborted confirmations exit 0 (not fixed). Details are in F1-F6 of the
live-check notes.

## 6. Recovery limits you should know

- **Secure Enclave machine that lost its keychain seed** (login keychain
  reset, item `nvolt-pq`/<machine-id> deleted, or a new macOS user profile):
  the machine cannot open its v2 wraps any more, and `pqvolt machine upgrade
  --force` cannot help. Upgrade is for RSA machines only; it refuses a p256
  machine, so it can never replace a keychain seed. Re-initialise instead:
  move `~/.nvolt/machine-info.json`, `~/.nvolt/se/<id>.key` and
  `~/.nvolt/pq/<id>.sealed` aside, run
  `pqvolt machine init --key-type p256 --secure-enclave`, join the vaults again
  (`pqvolt init` / `pqvolt join`) and have a machine with access grant the new
  id. Remove the old machine id from each vault with `pqvolt machine rm` and
  run `pqvolt rotate` there.
- **RSA machine with `pq_sealer: software`**: `~/.nvolt/private_key.pem` keys
  the sealer of the ML-KEM seed. Keep it even after `pqvolt rebind --pkcs11`
  (rebind now says so); without it the v2 wraps are lost.
- **Project vaults in other directories**: `pqvolt machine upgrade` only sees
  `./.nvolt` and the org vaults. In any other project directory, run it again
  there; until then push/grant/sync/rotate in that vault refuse with
  "run `pqvolt machine upgrade` in this directory first".
- **A failed `pqvolt machine upgrade --force`** (no vault took the new key)
  restores the old seed and keeps the new one as `~/.nvolt/pq/<id>.sealed.new`.
  If no vault lists its key, delete it; the next `--force` refuses until you do.

