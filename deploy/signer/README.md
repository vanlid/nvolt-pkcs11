# pqvolt-signer

A small Docker Compose service on the Mac mini that signs the Android release
APK. CI builds an **unsigned** `pqvolt-android-unsigned.apk` for every `v*` tag
and attests it. Every 5 minutes this service looks for releases that have the
unsigned APK but no signed `pqvolt-android.apk`. For each one it:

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

The service writes its log to stdout (`docker compose logs`). It is idempotent:
a signed release is skipped, and a pass that fails halfway is completed on the
next pass. A release that already has a signed APK (an earlier pass, or signed
by hand) is accepted only when its unsigned APK passes the same attestation
checks and the signed APK holds exactly that APK's entries (same CRC-32 and
size per entry, signature files aside): an APK signed with the right key but
taken from another release is refused. The done marker records the signed
sha256; every pass compares it with the release's `SHA256SUMS` and checks the
release again when they differ. Release candidates (`v1.0.25.2-rc1`, published as GitHub
prereleases) are signed too. Drafts are skipped, and so are releases whose tag
does not start with `v` (for example `dev`).

## Security model

- **Pull model, no self-hosted runner.** The repo is public. A self-hosted runner
  that holds the signing key could be reached by workflow code, for example from
  a fork PR or a modified workflow on a branch. Here, nothing on GitHub can reach
  the Mac. The signer only polls the GitHub API, and the only thing it acts on is
  an attested artifact.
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
  `pqvolt-signer` (GH_TOKEN, NTFY_TOPIC). `~/.nvolt` and the Mac's main key are
  **never** mounted. The Mac's own identity is a file key too, so this is not
  weaker. It is narrower. Moving either to the Secure Enclave is a later decision.
- **Secrets stay out of files and logs.** There is no env_file and no secret in
  compose.yml. Each pass runs under `pqvolt run -p pqvolt-signer`. The keystore
  is decrypted only inside a second `pqvolt run -p nvolt-android-signing`
  (`bin/sign-apk.sh`), which does not get the GitHub token or the ntfy topic.
  The keystore goes to a 0600 file on the `/work` tmpfs and is deleted on exit.
  Passwords go through environment variables, never on a command line. The ntfy
  topic is passed to curl through a config pipe and is never logged. The tests
  check that the token, topic and password never appear in the log.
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
  workflow, and you get an ntfy push on every signing. **If a signing push comes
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

## Configuration

Everything repo- or org-specific is in **`signer.conf`**: `REPO`, `SIGNER_WORKFLOW`,
asset names, the expected certificate, the vault repo and project names, and
the ntfy server. If the repo moves (for example to the `pqvolt` org; whether to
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
network access and no real release or vault. Covered: happy path, idempotency,
already-signed releases, an APK from another release signed with the right
key (refused), SHA256SUMS drift on done releases, SHA256SUMS repair, failed attestation, attestation for
the wrong ref, bad tag, checksum mismatch, wrong certificate, one bad release
not blocking others, errors and alert rate limiting, drafts and non-v tags,
lock, missing vault access, the service loop and SIGTERM, and secrets never
appearing in logs. The shell tests need bash 5, GNU coreutils and flock, so they
run only in the container (macOS has bash 3.2 and no flock).

## User steps (do these yourself, in order)

All commands run on the Mac in this folder (`cd deploy/signer`). Over ssh, first
run `export PATH=/usr/local/bin:$PATH`. `docker compose run --rm signer ...` runs a
one-off container with the same volume. It does not start the service.

1. **Pin the pqvolt binary.** Once the rc2 release exists, check the asset and
   fill in both `PQVOLT_*` lines in `versions.env`:
   ```
   gh release download v1.0.25.2-rc2 -R vanlid/nvolt-pkcs11 -p pqvolt-linux-amd64-no-pkcs11-static -p SHA256SUMS -D /tmp/pq
   gh attestation verify /tmp/pq/pqvolt-linux-amd64-no-pkcs11-static -R vanlid/nvolt-pkcs11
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
   pqvolt machine grant <signer-machine-id> -p pqvolt-signer     # after step 6 created the project
   ```
   Grant nothing else.

6. **Put the GitHub token and the ntfy topic in the vault.** The token is a
   fine-grained personal access token: GitHub -> Settings -> Developer settings ->
   Fine-grained tokens. Settings:
   - Resource owner: `vanlid`. Repository access: **Only select repositories ->
     `vanlid/nvolt-pkcs11`**.
   - Repository permissions: **Contents: Read and write** (list releases,
     download and upload release assets), **Attestations: Read-only** (for
     `gh attestation verify`), Metadata: Read-only (added automatically).
     Nothing else, and no account permissions.
   - Expiration: your choice (for example 1 year). Note the date.

   Push the values without putting them on a command line. From a folder that
   is not `~`:
   ```
   umask 077; f=$(mktemp); read -rs -p 'GH token: ' t; echo; read -rs -p 'ntfy topic: ' n; echo
   printf 'GH_TOKEN=%s\nNTFY_TOPIC=%s\n' "$t" "$n" > "$f"; unset t n
   pqvolt push -p pqvolt-signer -f "$f"; rm -f "$f"
   ```
   Then grant the project (step 5, second line). `nvolt-android-signing`
   already holds `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD` (and
   optionally `ANDROID_KEY_ALIAS`, default `nvolt`).

7. **Dry check, then start:**
   ```
   docker compose run --rm signer signer.sh --once     # one pass, logs to the terminal
   docker compose up -d
   ```

### Operating it

- **Logs:** `docker compose logs -f signer`. Health: `docker ps` shows `healthy`
  when a full pass (vault decrypt + release listing) finished in the last 17 min.
  If the vault itself can't be read, ntfy can't be reached either (the topic is
  in the vault). In that case the container turns `unhealthy`; check the logs.
- **New grants or rotated secrets** arrive by themselves: every pass runs
  `git pull --ff-only` on the vault clone before `pqvolt run`.
- **Rotate the token:** create the new token (same settings as in step 6), push
  it the same way (`pqvolt push -p pqvolt-signer -f ...`; the file holds both
  lines), and the next pass uses it. Then delete the old token on GitHub.
- **On an alert:**
  - *REFUSED (attestation / checksum / tag):* the release was **not** signed.
    Check the release, the workflow run and the tag. If the build is legitimate
    (for example the workflow path changed), fix `signer.conf` or the release,
    and the next pass retries. Identical alerts repeat at most once an hour.
  - *REFUSED (unexpected certificate):* the keystore in `nvolt-android-signing`
    is not the release key. Do not change `EXPECTED_CERT` unless you rotated the
    key on purpose.
  - *signer error:* a GitHub or network failure. It retries every 5 minutes. If
    it persists, read the log.
  - *A "signed" push you didn't expect:* delete `pqvolt-android.apk` from that
    release, stop the signer, and investigate the tag and the workflow run.
- **Stop:** `docker compose stop` (pause) or `docker compose down` (remove the
  container). The identity stays in the volume. To revoke for good, run
  `pqvolt machine rm pqvolt-signer` from another machine (this also rotates
  the keys), remove the deploy key, delete the token, and then
  `docker compose down -v` (deletes the volume).
