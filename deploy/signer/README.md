# pqvolt-signer

A small Docker Compose service on the Mac mini that signs the Android release
APK and, in the same pass, each release's `release.json` (see "release.json and
the release key" below). CI builds an **unsigned** `pqvolt-android-unsigned.apk` for every `v*` tag
and attests it. When the release is published, `release.yml` posts
`release <tag> ready` to a private ntfy **trigger topic**; this service keeps a
subscription to that topic open and then runs a check. It also runs a full
check when the container starts and once a day as a fallback (see
"Triggers"). A check lists the releases that have the unsigned APK but no
signed `pqvolt-android.apk`. For each one it:

1. downloads the unsigned APK;
2. checks with `gh attestation verify` that the APK was built by
   `.github/workflows/release.yml` of the repo, from `refs/tags/<that tag>`, on a
   GitHub-hosted runner. If the check fails, it refuses and alerts, and nothing
   is signed;
3. signs the APK with the release key from pqvolt project `nvolt-android-signing`,
   the same way `scripts/android-release.sh` does: `zipalign` + `apksigner`. It
   then checks that the certificate is
   `c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a`, and refuses
   if it isn't;
4. uploads `pqvolt-android.apk` to the release and updates that release's
   `SHA256SUMS` (only the `pqvolt-android.apk` line; every other line stays as it is);
5. sends an ntfy push for each signing ("pqvolt vX signed" + sha256), each
   refusal and each error.

The signed APK is then attested by GitHub, not by this service (25.3): the
`attest-signed-apk` job of `release.yml` (GitHub-hosted, no key) waits for
`pqvolt-android.apk` and its `SHA256SUMS` line, repeats checks 2-4 above
(attestation of the unsigned APK, same entries, the certificate) with copies of
this service's functions (`.github/scripts/signed-apk.sh`; its test fails when
they drift), checks that `SHA256SUMS` differs from the attested one only in the
signed APK's line, and attests `pqvolt-android.apk` and the final `SHA256SUMS`.
Nothing about the signer changes: it still trusts only the unsigned APK's
attestation, and it never sees that job. Keep `EXPECTED_CERT` (signer.conf) and
the job's `EXPECTED_CERT` equal; the test checks it.

The service writes its log to stdout (`docker compose logs`). It is idempotent:
a signed release is skipped, and a pass that fails halfway is completed on the
next check. A release that already has a signed APK (an earlier pass, or signed
by hand) is accepted only when its unsigned APK passes the same attestation
checks and the signed APK holds exactly that APK's entries (same CRC-32 and
size per entry, signature files aside): an APK signed with the right key but
taken from another release is refused. The done marker records the signed
sha256; every check compares it with the release's `SHA256SUMS` and checks the
release again when they differ. Release candidates (`v1.0.25.2-rc1`, published as GitHub
prereleases) are signed too. Drafts are skipped, and so are releases whose tag
does not start with `v` (for example `dev`).

## release.json and the release key (25.3, user ruling 3)

User ruling (2026-12-11): "use our own hybrid signature". `pqvolt self-update`
(and the apps) trust a release only through `release.json.sig`: a hybrid
signature (Ed25519 + ML-DSA-65, both must verify) over the exact bytes of the
release's `release.json`, by the **release key**, whose public half is compiled
into pqvolt (`pkg/core/release/keys.go`).

- **Where the key lives:** in the vault (user ruling 2026-12-11: all signing
  keys in `vanlid/secrets`): project `pqvolt-release-signing`, environment
  `default`, variable `RELEASE_SIGNING_KEY` (the key file, base64), granted to
  the five machines (the signer, the PC's TPM and WSL key, the YubiKey, the
  Mac). `RELEASE_KEY_PROJECT` in `signer.conf`. The signer reads it only while
  it signs: `bin/release-sign.sh` runs inside `pqvolt run -p
  pqvolt-release-signing`, writes the key to a 0600 file on the `/work` tmpfs
  for the two pqvolt calls and deletes it. Never in GitHub, the repo or a log.
  (Before 2026-12-12 the key was only in the data volume,
  `/data/release-key/release.key`; that copy is kept until the vault path is
  verified and then deleted by hand, user step 10.)
- **When it signs:** in the same pass as the APK, after it. A tag's run of
  `release.yml` publishes `release-unsigned.json` (attested by the tag run, not
  in `SHA256SUMS`). For each release that has `release-unsigned.json` the signer:
  1. verifies its attestation like the unsigned APK's (release workflow,
     `refs/tags/<tag>`, GitHub-hosted runner, sha256) and also at the commit
     its `commit` field names (`--source-digest`, `sourceRepositoryDigest`),
     and that it names `<tag>`;
  1b. enforces "build once, promote" itself, without trusting the tag's own
     workflow for it (rc1 review H1): the commit must be on `develop`
     (`gh api repos/<repo>/compare/develop...<commit>` is `behind` or
     `identical`; a commit only on another branch, `dist` included, has no
     develop build and is refused), and every `cli`, `cli-alias`, `helper`
     (`pqvolt-se-darwin-<arch>`) and `module` file the release lists is downloaded, must have the listed sha256 and
     size, and must be attested by the release workflow at
     `refs/heads/develop` at that commit (GitHub-hosted, exact-match check on
     gh's JSON). Any failure: REFUSED, nothing signed;
  2. adds the signed `pqvolt-android.apk` of step 1 (name, sha256, size; none
     when the release has no APK) and signs the result:
     `pqvolt release-key sign --key <key file> --release <tag> --from release-unsigned.json
     --add pqvolt-android.apk release.json` (pqvolt signs only a valid
     `release.json` and writes it in `release-json.sh`'s exact layout), in a
     process without the GitHub token or the ntfy secrets;
  3. checks the new signature (`pqvolt release-key verify --key`) and uploads
     `release.json.sig`, then `release.json` (clients skip a release without
     `release.json`, so none sees one without its signature) when the published
     ones differ.
     Signing is deterministic: a later pass rebuilds the same bytes, so a pass
     that died between the uploads is completed, and a replaced file is put back
     (alert "release.json replaced"). Neither file is listed in `SHA256SUMS`
     (the attest-signed-apk job's `SHA256SUMS` check is unchanged).
  The final `release.json` therefore supersedes `release-unsigned.json`: it is
  the same content plus the signed APK, protected by the release key instead of
  an attestation (the attested input stays published next to it).
- A release with `release-unsigned.json` but no `release.json.sig` is picked up
  by every pass; a missing key is an error alert (retried), nothing is signed.
- The **dev** release is signed here too (see "The rolling dev release" below).
- **Needs** a pqvolt with `release-key` (1.0.25.3 or a dev build of it) in the
  image: `PQVOLT_URL`/`PQVOLT_SHA256` in `versions.env`.
- **Trust:** the same as for the APK (see the threat notes): the signer signs
  what an attested tag run produced, and pushes "release.json signed" for each.
  A GitHub compromise alone cannot make self-update install anything (no
  signature). A pushed tag with a changed workflow can no longer get other
  binaries signed: the signer itself requires the develop build of a develop
  commit for every binary and module (step 1b). It would still sign the apps
  and release.json of such a tag, so an unexpected "signed" push is an
  incident.

### The rolling dev release (25.3)

User ruling (2026-12-11): all signing keys live in `vanlid/secrets`, no signing key in GitHub secrets, the
signer signs dev builds too (its poll, like the APK). `pqvolt-dev` trusts only the dev key, `pqvolt` only the
release key.

- **Key:** vault project `pqvolt-dev-signing` (`DEV_KEY_PROJECT` in `signer.conf`), environment `default`,
  variable `DEV_SIGNING_KEY` (the key file, base64), granted to the five machines including the signer. The
  public half is `devKeys` in `pkg/core/release/keys.go`. `bin/release-sign.sh` is the same helper as for
  the release key, told which variable to read; the dev key is only ever read for the release with tag `dev`.
- **Flow:** a push to `develop` makes `release.yml` re-create the rolling `dev` prerelease (tag `dev`) with the
  binaries and an attested `release-unsigned.json` (attested by that develop run, `refs/heads/develop`), and
  no `release.json`. The job "Trigger the APK signer" posts "release dev ready" to the trigger topic (the
  signer accepts any trigger text: it only starts a check). The signer's pass (same loop as the tags) does,
  for the `dev` release: it must be a prerelease; `release-unsigned.json` is attested at `refs/heads/develop`
  at the commit it names, channel `dev`, release `dev`; that commit is on develop (`behind` or `identical`);
  every cli/cli-alias/helper/module it lists has the listed sha256/size and is attested at
  `refs/heads/develop` at that commit; then it signs with the dev key, verifies, uploads
  `release.json.sig` first, then `release.json`. No APK (the dev app is not built yet).
- **Ruling: develop's head or an ancestor.** A rolling release stays published while develop moves on
  (docs-only pushes build nothing, the next build takes minutes), so requiring the head would leave dev
  unsigned in those windows. An ancestor is still a develop commit with attested files.
- **Deterministic, never twice for different content:** a pass rebuilds the same bytes and uploads nothing when
  the published pair matches. The state remembers, per GitHub release id, the sha256 of the
  `release-unsigned.json` it signed (`/data/state/dev-signed/`, only the newest id). A new develop push
  re-creates the release (new id) and is simply signed again; the same release showing other content later is
  REFUSED and alerted, nothing is signed.
- **Delay:** the signer signs within about a minute of the trigger (`TRIGGER_MIN_GAP`), at the latest at the
  next daily check. Until it has, `pqvolt-dev self-update --check` finds no signed `release.json` for the
  new dev release and refuses (fail closed); nothing breaks.
- **Missing dev key or vault project:** error alert ("dev key unavailable"), nothing signed, retried after
  `CHECK_RETRY`.
- **User steps (once):** (1) the vault project `pqvolt-dev-signing` exists and is granted to the signer
  (done 2026-12-12); (2) rebuild the signer image first, then merge the CI change (so no dev release is left
  unsigned for long); (3) delete the GitHub secret `DEV_RELEASE_SIGNING_KEY` (the old dev key is no longer
  trusted); (4) existing `pqvolt-dev` installs trust only the old dev key and need a one-time reinstall with
  `install.sh`.

## Security model

- **Pull model, no self-hosted runner.** The repo is public. A self-hosted runner
  that holds the signing key could be reached by workflow code, for example from
  a fork PR or a modified workflow on a branch. Here, nothing on GitHub can reach
  the Mac. The signer only makes outbound connections (GitHub API, the vault
  repo, ntfy), and the only thing it acts on is an attested artifact.
- **The trigger is not trusted.** A message on the trigger topic only starts a
  check: the signer still lists the releases through the GitHub API (its own
  token) and verifies each APK's attestation before signing. The message text
  is never interpreted (it is only logged, sanitised and truncated). Anyone who
  knows the trigger topic can therefore only make the signer run a check, and
  floods coalesce into at most one check per minute (`TRIGGER_MIN_GAP`); checks
  never overlap (one listener process + `flock`). Replayed messages are
  harmless for the same reason.
- **What it trusts:** GitHub's artifact attestation (Sigstore, issued by
  `token.actions.githubusercontent.com`). The attestation must say that the exact
  bytes of the unsigned APK came from `$REPO/.github/workflows/release.yml` running
  on `refs/tags/<tag>` on a GitHub-hosted runner. gh checks this
  (`--repo --signer-workflow --source-ref --deny-self-hosted-runners`), and
  the signer checks gh's JSON again (source ref, repo, workflow URI, runner,
  subject sha256). If the JSON is not in the expected form, the signer refuses.
  Tags must match `^v[0-9][0-9A-Za-z.+-]*$`. If the release's `SHA256SUMS` lists
  the unsigned APK, the sha256 must match.
- **Narrow identity.** The container has its **own** pqvolt machine identity: a file
  key in the Docker volume `pqvolt-signer-data`, which is never on the Mac's
  filesystem. It is granted only `nvolt-android-signing` (the keystore) and
  `pqvolt-signer` (GH_TOKEN, NTFY_TOPIC, PQVOLT_SIGNER_TOPIC, optional NTFY_AUTH). `~/.nvolt` and the Mac's main key are
  **never** mounted. The Mac's own identity is a file key too, so this is not
  weaker. It is narrower. Moving either to the Secure Enclave is a later decision.
- **Secrets stay out of files and logs.** There is no env_file and no secret in
  compose.yml. Each pass runs under `pqvolt run -p pqvolt-signer`. The keystore
  is decrypted only inside a second `pqvolt run -p nvolt-android-signing`
  (`bin/sign-apk.sh`), which does not get the GitHub token or the ntfy topics.
  The long-running listener never holds the GitHub token either: it reads only
  the trigger topic (and NTFY_AUTH) from the vault, on each connect.
  The keystore goes to a 0600 file on the `/work` tmpfs and is deleted on exit.
  Passwords go through environment variables, never on a command line. Both
  ntfy topics and the ntfy token are passed to curl through a config pipe
  (`curl -K`), never on a command line, and are never logged. The tests check
  that the token, topics and password never appear in the log or in any curl
  command line.
- **Container hardening.** Read-only root fs, `/work` tmpfs, non-root uid 10001,
  `cap_drop: ALL`, `no-new-privileges`, pinned image and tools (see `versions.env`).
- **Using one vault project instead of two:** the signer can run with a single
  project if that project is granted narrowly. Set `SECRETS_PROJECT` and
  `SIGNING_PROJECT` to the same name in `signer.conf`. Two projects are the
  default because then the GitHub token never sits in the keystore project, and
  rotating one doesn't touch the other.

### Threat notes

- An attestation proves **provenance, not review**. If someone can change
  `release.yml` (or what it builds) and push a `v*` tag, the signer will sign
  what that tag produces. This is mitigated by: only tags are accepted (no
  branches or PRs), the attestation is bound to the tag's ref and to the release
  workflow, the CLI binaries and modules must be the develop build of a
  develop commit (checked by the signer, not by the tag's workflow), and you
  get an ntfy push on every signing. **If a signing push comes
  for a release you didn't make, treat it as an incident** (see "On an alert").
  Tag protection rules / rulesets on `v*` make this stronger.
- The GitHub token can write release assets of this one repo (contents
  read/write). If it leaks, someone can replace assets. They still cannot get
  anything signed: the signer signs only attested builds, and the private key
  never leaves the container.
- If the Mac or Docker Desktop is compromised, so is the key. That was already
  true for `scripts/android-release.sh`.
- The vault deploy key is read-only in normal operation. Write access is needed
  once, for the join (see the steps below).

## Triggers

- **Trigger:** the last job of `release.yml` (`signer-trigger`, `v*` tag pushes
  only, never the `workflow_dispatch` dev build, no token permissions) runs
  after the release is published and posts `release <tag> ready` to
  `$PQVOLT_NTFY_SERVER/<PQVOLT_SIGNER_TOPIC>`. The topic and token go to curl on
  stdin (`curl -K -`) and are masked (`::add-mask::`). It never fails the
  release: no secret = a notice, ntfy down = a warning.
- **Subscription:** the container holds `GET $NTFY_SERVER/<topic>/json?since=<id>`
  open (`curl -N`), handles ntfy's `open`/`keepalive`/`message` events, and
  keeps the id of the last message in the volume (`/data/state/ntfy-since`).
  Every reconnect asks for the messages after that id, so a message posted
  while the connection was down (or the container was restarted) is still
  delivered, as long as it is in ntfy's cache (12 h on ntfy.sh). Reconnect
  backoff doubles from 5 s to 10 min; a connection silent for 150 s (ntfy
  sends a keepalive every 45 s) counts as dead. The stream is also renewed
  every 6 h, which picks up a rotated topic or token from the vault.
- **Fallback:** a full check at every container start, and at least once a day
  (`FALLBACK_INTERVAL`), whether or not ntfy works. A check that failed (GitHub,
  vault or network, or an upload error) is retried after 15 min (`CHECK_RETRY`).
- **When ntfy is down** (or the trigger topic is missing from the vault): the
  signer logs it, keeps retrying the stream with backoff, and still signs at
  the start check and the daily check, so a release is signed at most a day
  late. Notifications to your phone fail as well while ntfy is down (logged).

## Configuration

Everything repo- or org-specific is in **`signer.conf`**: `REPO`, `SIGNER_WORKFLOW`,
asset names, the expected certificate, the vault repo and project names, and
the ntfy server (`NTFY_SERVER`, used for both topics) and the trigger timings.
If the repo moves (for example to the `pqvolt` org; whether to
rename or transfer is your call), change `REPO` there, rebuild, and it's done.
The tests run against a different `REPO`, so nothing else hard-codes it.

The pins are in **`versions.env`**: Android build-tools 36.0.0 (apksigner +
zipalign), gh 2.106.1, the Ubuntu apt snapshot, and the pqvolt binary. The
base image (Temurin 21 JRE, Ubuntu 24.04) is pinned by digest at the top of the
`Dockerfile`. The image is `linux/amd64` because Google ships Linux build-tools
for x86_64 only. On the Apple-silicon Mac it runs under Docker Desktop's amd64
emulation (a signing takes a few seconds).

## Tests

```
deploy/signer/test.sh
```

This builds a **test** image (`pqvolt-signer:test`) with a locally built pqvolt
(`--build-arg PQVOLT_SOURCE=local`). It checks that the release build refuses
the placeholder pin, then runs `tests/run-tests.sh` inside the image with a
read-only root fs. The tests use real apksigner, zipalign, keytool, jq and
flock, a throwaway keystore generated by the test, a tiny fake unsigned APK
(`tests/fixtures/`), and PATH shims for `gh`, `curl` and `pqvolt`. There is no
network access and no real release or vault. Covered: happy path, idempotency, release.json (rebuilt with the signed APK, signed with a test release key by the real pqvolt, repaired when lost or replaced, refused when unattested or for another tag, error without a key), build once, promote (commit not on develop, attestation at another commit or of another workflow, a CLI binary not attested by develop, swapped, missing or listed under another kind: all refused),
already-signed releases, an APK from another release signed with the right
key (refused), SHA256SUMS drift on done releases, SHA256SUMS repair, failed attestation, attestation for
the wrong ref, bad tag, checksum mismatch, wrong certificate, one bad release
not blocking others, errors and alert rate limiting, drafts and non-v tags,
lock, missing vault access, secrets never appearing in logs, and the
listener against a mock ntfy (`tests/mocks/curl` speaks ntfy's publish and JSON
stream): start check, a trigger posted by the real `release.yml` step (extracted
from the workflow), fake/hostile/junk triggers, flood coalescing and the
minimum gap, the lock, `?since=` resume after a reconnect and after a restart,
ntfy down (backoff, start and fallback checks still run), a silent stream,
missing or mixed-up topics, the healthcheck, SIGTERM, and the workflow step's
masking, soft failure and skip. `test.sh` also runs `actionlint` on
`release.yml` when it is installed. The shell tests need bash 5, GNU coreutils and flock, so they
run only in the container (macOS has bash 3.2 and no flock).

## User steps (do these yourself, in order)

All commands run on the Mac in this folder (`cd deploy/signer`). Over ssh, first
run `export PATH=/usr/local/bin:$PATH`. `docker compose run --rm signer ...` runs a
one-off container with the same volume. It does not start the service.

1. **Pin the pqvolt binary.** Once the rc2 release exists, check the asset and
   fill in both `PQVOLT_*` lines in `versions.env`:
   ```
   gh release download v1.0.25.2-p11 -R pqvolt/pqvolt -p pqvolt-linux-amd64-no-pkcs11-static -p SHA256SUMS -D /tmp/pq
   gh attestation verify /tmp/pq/pqvolt-linux-amd64-no-pkcs11-static -R pqvolt/pqvolt
   grep pqvolt-linux-amd64-no-pkcs11-static /tmp/pq/SHA256SUMS     # -> PQVOLT_SHA256
   ```
   The build fails with a clear message until you do this.

2. **Build:** `docker compose build`

3. **Create the signer's identity and vault deploy key, inside the volume:**
   ```
   docker compose run --rm signer pqvolt machine init --name pqvolt-signer
   docker compose run --rm signer bash -c 'mkdir -p /data/ssh && ssh-keygen -t ed25519 -N "" -C pqvolt-signer-vault -f /data/ssh/id_ed25519 && cat /data/ssh/id_ed25519.pub'
   ```
   Write down the machine ID that `machine init` prints.

4. **Join the vault.** On GitHub, open `vanlid/secrets` -> Settings -> Deploy keys
   -> Add. Paste the public key and, **for this step only**, tick "Allow write
   access". Then run:
   ```
   docker compose run --rm -e GIT_AUTHOR_NAME=pqvolt-signer -e GIT_AUTHOR_EMAIL=pqvolt-signer@localhost \
     -e GIT_COMMITTER_NAME=pqvolt-signer -e GIT_COMMITTER_EMAIL=pqvolt-signer@localhost \
     signer pqvolt join --repo vanlid/secrets
   ```
   If the vault holds hybrid (ML-KEM) machines and `pqvolt machine list` shows
   the signer without an ML-KEM key, also run
   `docker compose run --rm <same -e flags> signer pqvolt machine upgrade --sealer software`
   now, while write access is still on.
   Then **delete the deploy key and add the same public key again without write
   access** (GitHub cannot edit a deploy key in place). From then on the signer
   only pulls.

5. **Grant it, from another machine that has access** (the Mac's normal shell or
   the PC). Use the machine ID from step 3:
   ```
   pqvolt machine grant <signer-machine-id> -p nvolt-android-signing
   pqvolt machine grant <signer-machine-id> -p pqvolt-signer     # after step 8 created the project
   ```
   Grant nothing else.

6. **Create the two ntfy topics.** They are two different random names, and
   both are secrets:
   - `NTFY_TOPIC`: your phone's notifications ("signed", "REFUSED", "error").
     Subscribe to it in the ntfy app. Nothing else posts there.
   - `PQVOLT_SIGNER_TOPIC`: the trigger. Only `release.yml` posts there and only
     the signer subscribes. Do **not** subscribe your phone to it, and never
     use the same name for both (the signer refuses to run with equal topics).

   ntfy creates a topic on first use, so "creating" one means picking an
   unguessable name, for example:
   ```
   echo "pqvolt-notify-$(openssl rand -hex 16)"     # -> NTFY_TOPIC
   echo "pqvolt-trigger-$(openssl rand -hex 16)"    # -> PQVOLT_SIGNER_TOPIC
   ```
   **Access control:** on ntfy.sh (and any ntfy server without auth) a topic is
   public to anyone who knows its name: they can read it and post to it. The
   random name is the only protection. Someone who learns the trigger topic can
   only make the signer run checks (see "Security model"); someone who learns
   the notification topic can read your signing pushes and post fake ones.
   If you self-host ntfy with access control, create a token there (for
   example `ntfy token add <user>`) that may read the trigger topic and write
   the notification topic; it goes into the vault as `NTFY_AUTH` (below) and
   is sent as `Authorization: Bearer <token>`. CI then needs its own token with
   write access to the trigger topic, as the optional secret `PQVOLT_NTFY_TOKEN`.
   The server is set in two places that must agree: `NTFY_SERVER` in
   `signer.conf` (container) and the repo variable `PQVOLT_NTFY_SERVER` (CI);
   both default to `https://ntfy.sh`, so with ntfy.sh you set neither:
   ```
   gh variable set PQVOLT_NTFY_SERVER -R pqvolt/pqvolt --body https://ntfy.example.org   # only when self-hosting
   ```

7. **Give CI the trigger topic** (GitHub secret, read from a prompt so it is not
   in your shell history):
   ```
   gh secret set PQVOLT_SIGNER_TOPIC -R pqvolt/pqvolt      # paste the trigger topic when asked
   gh secret set PQVOLT_NTFY_TOKEN -R pqvolt/pqvolt        # only with a self-hosted ntfy with auth
   ```
   Without the secret the release still works: the trigger job prints a notice
   and the signer finds the release at its next daily check.

8. **Put the GitHub token and the ntfy topics in the vault** (project
   `pqvolt-signer`). The token is a
   fine-grained personal access token: GitHub -> Settings -> Developer settings ->
   Fine-grained tokens. Settings:
   - Resource owner: `vanlid`. Repository access: **Only select repositories ->
     `pqvolt/pqvolt`**.
   - Repository permissions: **Contents: Read and write** (list releases,
     download and upload release assets), **Attestations: Read-only** (for
     `gh attestation verify`), Metadata: Read-only (added automatically).
     Nothing else, and no account permissions.
   - Expiration: your choice (for example 1 year). Note the date.

   Push the values without putting them on a command line. From a folder that
   is not `~`:
   ```
   umask 077; f=$(mktemp); read -rs -p 'GH token: ' t; echo; read -rs -p 'ntfy notification topic: ' n; echo
   read -rs -p 'ntfy trigger topic: ' g; echo
   printf 'GH_TOKEN=%s\nNTFY_TOPIC=%s\nPQVOLT_SIGNER_TOPIC=%s\n' "$t" "$n" "$g" > "$f"; unset t n g
   pqvolt push -p pqvolt-signer -f "$f"; rm -f "$f"
   ```
   To add or change only the trigger topic later (`push -k` adds/overrides
   that one key and keeps the others; the topic is briefly visible in the
   local process list, which is acceptable for a name that only causes checks):
   ```
   read -rs -p 'ntfy trigger topic: ' g; echo
   pqvolt push -p pqvolt-signer -k "PQVOLT_SIGNER_TOPIC=$g"; unset g
   ```
   Optional, self-hosted ntfy with auth only: add `NTFY_AUTH=<token>` the same
   way as the file above (a token belongs in a file, not on a command line).
   Then grant the project (step 5, second line). `nvolt-android-signing`
   already holds `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD` (and
   optionally `ANDROID_KEY_ALIAS`, default `nvolt`).

9. **Dry check, then start:**
   ```
   docker compose run --rm signer signer.sh --once     # one check, logs to the terminal
   docker compose up -d
   docker compose logs -f signer                       # expect "check (start)" and "trigger stream: connected"
   ```
   To test the trigger without a release, post anything to the trigger topic
   (it only causes a check, about a minute apart at most); the log shows
   `trigger: message ...` and `check (1 trigger message(s))`.

10. **Release key** (the key exists; this is how it was moved, and how to rotate):
    the key lives in the vault (see "Where the key lives"). To store a new one
    (rotation): generate it on a trusted machine into a temp file,
    `pqvolt release-key generate --out FILE`, put it in the vault WITHOUT
    printing it (`printf 'RELEASE_SIGNING_KEY=%s\n' "$(base64 <FILE | tr -d '\n')"
    >env; pqvolt push -p pqvolt-release-signing -f env`), grant the five
    machines (`pqvolt machine grant <id> -p pqvolt-release-signing`), delete the
    temp files, and paste the public key (`pqvolt release-key public --key FILE`
    before deleting, one Go line) into `releaseKeys` of `pkg/core/release/keys.go`
    next to the old one, so that a rotation release signed by the old key
    reaches every install (see SECURITY.md, rotation). Deleting the old copy in
    the data volume: `docker compose exec signer rm -rf /data/release-key`
    (only after a release was signed from the vault).

### Operating it

- **Logs:** `docker compose logs -f signer`. Health: `docker ps` shows `healthy`
  while the trigger stream is alive (a line within the last 3 min) or the last
  full check (vault decrypt + release listing) finished in the last 26 h.
  If the vault itself can't be read, ntfy can't be reached either (the topics
  are in the vault), so after a day the container turns `unhealthy`; check the
  logs.
- **New grants or rotated secrets** arrive by themselves: every check and every
  stream connect runs `git pull --ff-only` on the vault clone before
  `pqvolt run`.
- **Run a check now:** `docker compose exec signer signer.sh --once` (it waits
  for nobody: if the service is in a check, it skips), or post anything to the
  trigger topic, or `docker compose restart signer`.
- **Rotate the token:** create the new token (same settings as in step 6), push
  it the same way (`pqvolt push -p pqvolt-signer -f ...`; the file holds both
  lines), and the next check uses it. Then delete the old token on GitHub.
- **On an alert:**
  - *REFUSED (attestation / checksum / tag):* the release was **not** signed.
    Check the release, the workflow run and the tag. If the build is legitimate
    (for example the workflow path changed), fix `signer.conf` or the release,
    and run a check (above), or wait for the next trigger or daily check.
    Identical alerts repeat at most once an hour.
  - *REFUSED (unexpected certificate):* the keystore in `nvolt-android-signing`
    is not the release key. Do not change `EXPECTED_CERT` unless you rotated the
    key on purpose.
  - *signer error:* a GitHub or network failure. It retries after 15 minutes.
    If it persists, read the log.
  - *A "signed" push you didn't expect:* delete `pqvolt-android.apk` from that
    release, stop the signer, and investigate the tag and the workflow run.
- **Stop:** `docker compose stop` (pause) or `docker compose down` (remove the
  container). The identity stays in the volume. To revoke for good, run
  `pqvolt machine rm pqvolt-signer` from another machine (this also rotates
  the keys), remove the deploy key, delete the token, and then
  `docker compose down -v` (deletes the volume).
