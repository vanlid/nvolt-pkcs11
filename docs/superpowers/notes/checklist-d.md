# Checklist D: pqvolt on the Pixel 10 (Android app)

Steps only you can do with the phone in hand. Run the Mac commands in Terminal on the Mac mini.
Use only the test vault `vanlid/nvolt-test-vault`. Never use `vanlid/secrets` for any of this.

Mac environment for every block below:

```sh
source ~/.zprofile
export JAVA_HOME=/opt/homebrew/opt/openjdk@21
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/28.2.13676358
export PATH=$PATH:$ANDROID_HOME/platform-tools:~/go/bin
```

## 1. Pixel prerequisites

1. Settings > About phone > tap **Build number** 7 times, then enter the PIN.
   Expected: "You are now a developer!"
2. Settings > System > Developer options > turn on **Wireless debugging**, on the same Wi-Fi as the Mac.
   Allow it on this network when asked.
3. Make sure a fingerprint is enrolled (Settings > Security & privacy > Device unlock > Fingerprint Unlock).

## 2. Pair adb over Wi-Fi

adb is `$ANDROID_HOME/platform-tools/adb` (already installed). If it is ever missing:
`sdkmanager --sdk_root=$ANDROID_HOME "platform-tools"` (or run `scripts/android-env.sh` from the repo).

1. On the phone: Wireless debugging > **Pair device with pairing code**. It shows an IP:port and a 6-digit code.
2. On the Mac:
   ```sh
   adb pair <ip>:<pairing-port>
   ```
   Type the 6-digit code. Expected: `Successfully paired to <ip>:<pairing-port>`.
3. Close the pairing dialog. The Wireless debugging screen shows **IP address & Port** (a different port). Then:
   ```sh
   adb connect <ip>:<port>
   adb devices
   ```
   Expected: `connected to <ip>:<port>`, then `<ip>:<port>   device` in the list.
   If it shows `unauthorized`, accept the prompt on the phone and run `adb devices` again.

## 3. Hardware test on the phone (StrongBox + fingerprint)

Do this before installing the release build (step 4). This step installs the **debug** build and the test APK,
which are signed with a different key. Gradle removes them after the run. If a release build is already installed,
run `adb uninstall dev.vanlid.pqvolt` first. That deletes the app's data, so the phone has to join again.

```sh
cd ~/dev/work/nvolt-pkcs11/mobile/android
./gradlew connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=dev.vanlid.pqvolt.hw.HwTest
```

- `ecdhMatchesSoftware` runs without a prompt.
- `sealRoundTrip` shows **2 fingerprint prompts**, one to seal and one to unseal. Touch the sensor for each.
  You have 120 s per prompt.
- Expected: `BUILD SUCCESSFUL`, with `Finished 2 tests on <Pixel>` and 0 failed.
  If only 1 prompt appears, the test still passes; note it in the report.
  If it fails with "StrongBox", the phone refused a StrongBox key. Note the message: the app does not fall back to weaker storage.

## 4. Install the app

**rc2 renames the app to pqvolt** (1.0.25.2, versionCode 1002503, application ID `dev.vanlid.pqvolt`, own icon: a
shield with a lattice and a bolt). The application ID changed, so Android treats it as a **new app** with fresh,
empty storage: it does NOT update the rc1 "nvolt" app (`dev.vanlid.nvolt`) and cannot read its keys.

1. **Uninstall the old nvolt app first**: long-press **nvolt** > App info > Uninstall, or
   `adb uninstall dev.vanlid.nvolt`. That deletes its token, sealed keys and the phone's keys.
2. Install pqvolt (below). The launcher shows **pqvolt** with the new icon.
3. The phone must **rejoin once**: rc1's machine (e.g. `wvanl-pixel-1dc14f18`) cannot be adopted any more (its
   keys belonged to the old app and are gone). On another machine remove it: `pqvolt machine rm wvanl-pixel-1dc14f18`
   (the CLI name `nvolt` still works as an alias of `pqvolt`), then do step 5 (token, add repo, Join) and step 6.2
   (grant the new ID).

**Without adb (simplest):** on the Pixel, open the rc2 GitHub release (once it is cut) in the browser (logged in to
GitHub; the repo is private), download `pqvolt-android.apk`, open it, allow "Install unknown apps" for the browser
once, and confirm Play Protect's warning ("Install anyway"). Optional check: its SHA-256 is listed in the
release's `SHA256SUMS`.

**With adb** (after step 2):

```sh
adb install -r ~/dev/work/out/rc2/pqvolt-android.apk
```

Expected: `Success`. The launcher shows **pqvolt**. The APK is signed with the same release key as rc1
(cert `C5:B2:C9:63:…:2B:9F:F6:5A`; CN still says "vanlid nvolt", that is fine), so later pqvolt releases install
as updates.

- If you get `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, a build signed with a different key is installed (for example
  the debug build from step 3). Run `adb uninstall dev.vanlid.pqvolt` and install again.
  Uninstalling deletes the app's token, its sealed keys and the phone's keys, so the phone has to join again.
- The APK is signed with the key from nvolt project `nvolt-android-signing` (cert SHA-256
  `C5:B2:C9:63:…:2B:9F:F6:5A`); updates must be signed with the same key.
- To rebuild: `OUT=~/dev/work/out/rc2 scripts/android-release.sh` (decodes the key from nvolt to a temp file,
  builds, verifies the certificate, copies to `$OUT/pqvolt-android.apk`; `APK_NAME=nvolt-android.apk` gives the old
  file name).

## 4a. rc1 installs (no longer adopted)

rc1's in-place update path (adopting `wvanl-pixel-<8 hex>` by its key) does not apply across the application ID
change: the pqvolt app starts with no keys, so there is nothing to adopt. Uninstall nvolt, install pqvolt and
rejoin once (step 4). The adoption code stays for pqvolt-to-pqvolt updates and does no harm.

## 5. App setup

1. On github.com: Settings > Developer settings > Fine-grained tokens > **Generate new token**.
   - Repository access: **Only select repositories** > `vanlid/nvolt-test-vault` (only this one).
   - Permissions > Repository > **Contents: Read and write**. Nothing else.
   - Copy the token (`github_pat_...`).
2. In the app: **Settings** > paste it into **GitHub token** > **Save token**.
   Expected: "Token saved" and "A token is stored." (it is encrypted with a StrongBox key).
   Settings also shows "This phone's key: SHA256:…" (the device key fingerprint). **Back**.
   The repo list shows "This phone: Pixel 10" (the device name from Settings > About phone > Device name).
   The machine ID is chosen when joining (step 5.4). Instead of pasting, you can scan the token: step 5a.
3. **Before adding the repo:** if the test vault on GitHub is still empty (only a README, no `machines/`),
   do the Mac setup and step 6.1 now, so the CLI creates the vault. Then come back here.
4. Type `https://github.com/vanlid/nvolt-test-vault` into **GitHub repo URL** > **Add repo**.
   Expected: the entry `vanlid_nvolt-test-vault` appears with "org vault" (detected from `machines/` in the clone).
   (Or **Scan QR**: step 5a.)
   Only github.com repos are accepted in this release: a `https://gitlab.com/...` URL is refused with
   "Only github.com repositories can be added in this release (other git hosts come later). Use https://github.com/<owner>/<repo>."
   Tap the repo. Expected: "Not joined: this phone is not in this repo yet." > **Join this phone**.
   The Join screen has a **Machine name** field, prefilled: `wvanl-pixel-10` when at least two machines in the repo
   share the `wvanl-` prefix, else the CLI default `m-pixel-10`. Below it: "Machine ID: <name>-<7 chars>" (the
   7 chars come from the phone's key fingerprint and may include `+`).
   - Name check: type `a/b`. Expected: the field turns red with "invalid machine name … must not contain '/', '\' or
     '..'" and **Join** is disabled. Clear it: "enter a machine name", Join disabled. Put the suggested name back.
   **Join**. Touch the sensor when asked ("Protect this phone's vault key").
   Expected: "Joined. Ask another machine to grant <machine-id>:" with the `pqvolt machine grant …` command.
   On GitHub the repo now has `machines/<machine-id>.json`. Use this ID as `<machine-id>` below
   (pqvolt always joins with a new ID; the rc1 ID is not kept, see 4a).

## 5a. QR onboarding (rc2)

On the Mac (CLI from this branch, see step 6 for `nv`):

1. Repo only:
   ```sh
   nv mobile link --repo vanlid/nvolt-test-vault
   ```
   Expected: a QR code in the terminal plus the link `nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fnvolt-test-vault`.
   Phone: repo list > **Scan QR**. First time: a screen explains the camera is used only to read the QR > **Allow camera**
   > Android asks for the camera permission > Allow. Point it at the QR.
   Expected: a dialog "Add this repo?" with `https://github.com/vanlid/nvolt-test-vault` and no token line.
   **Cancel** first: nothing is added. Scan again > **Add**: the repo appears (or the add reports it already exists).
2. Repo + token (fine-grained token from step 5.1):
   ```sh
   nvolt run -p pqvolt-test -- pqvolt mobile link --repo vanlid/nvolt-test-vault --with-token
   (the token is read from vanlid/secrets, project pqvolt-test; or paste your own via the hidden prompt)
   ```
   Paste the token at the hidden prompt (or set `NVOLT_GITHUB_TOKEN`; never as an argument). Expected: the QR plus a
   WARNING that it contains a secret; the printed link has no token.
   Phone: **Settings** > **Scan QR** > scan. Expected: the dialog shows the repo URL and
   "A GitHub token (hidden) will be stored on this phone … replacing the current token". The token itself is never shown.
   **Add**. Expected: "Added https://github.com/vanlid/nvolt-test-vault; token saved", Settings shows "A token is stored."
   Clear the terminal afterwards (`clear`), the QR stays on screen otherwise.
3. Negative: scan any other QR (e.g. a website QR) or an `http://` variant.
   Expected: "Not a pqvolt link: …" (no token text in it); no dialog, nothing added, the stored token unchanged.
4. Camera denied: Settings > Apps > pqvolt > Permissions > Camera > Don't allow, then **Scan QR** > **Allow camera** >
   deny. Expected: a message saying how to allow it or type the URL instead; **Cancel** returns. The app keeps working.

## 5b. Settings > About (rc2)

**Settings**, scroll down. Expected, under **About**: exactly "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.", "Version 1.0.25.2 (1002503)", a link
`https://github.com/vanlid/nvolt-pkcs11` (opens the browser; issues go there) and **License**. **License** shows the
full LICENSE (MIT License with Commons Clause) with both lines "Copyright (c) 2025 nvolt.io" and "Portions Copyright
(c) 2025-2026 vanlid (nvolt-pkcs11 fork changes)".

## 6. End to end with the CLI on the Mac

Use a separate nvolt home so nothing touches your real `~/.nvolt`, and build the CLI from this branch:

```sh
cd ~/dev/work/nvolt-pkcs11 && go build -o ~/dev/work/out/pqvolt ./cmd/pqvolt
export NVOLT_CONFIG=$HOME/.nvolt-phone-test
alias nv=~/dev/work/out/pqvolt
mkdir -p ~/nvolt-phone-test && cd ~/nvolt-phone-test
```

(The org vault clones over SSH as `git@github.com:vanlid/nvolt-test-vault.git`. `ssh -T git@github.com` must greet you.)

1. Create the vault and a secret (skip this if you already did it during step 5.3):
   ```sh
   nv init --repo vanlid/nvolt-test-vault
   nv push -p phonetest -e default -k GREETING=hello-from-mac
   ```
   Expected: init reports the repo cloned and this Mac's machine added. The push reports the secret encrypted, committed and pushed.
2. Grant the phone. Use the ID from the app:
   ```sh
   nv machine grant '<machine-id>' -p phonetest -e default
   ```
   Answer `y`. Expected: "Access granted to <machine-id>" and "Changes committed and pushed".
3. Phone: open the repo (opening it syncs) or tap **Sync**. Expected: "Joined as <machine-id>", project **phonetest**,
   and a sync message from the core: "Updated: N new change(s) (latest: <commit subject>)" right after the grant was
   pushed, "Already up to date" when nothing came in, plus " · N local change(s) not pushed" when the phone has
   unpushed edits. Never a bare "Up to date".
   Tap phonetest > **default** > **GREETING** > **Reveal** > touch the sensor.
   Expected: `hello-from-mac`, with "Hidden again in 30 s." It disappears after 30 s.
4. Phone: in **New value** type `hello-from-pixel` > **Save** (fingerprint if the env was locked).
   Expected: "Saved GREETING locally, not pushed yet" with a **Push now** button in the message. Tap **Push now**.
   Expected: "Pushed" (no Push now button any more). (The repo screen's **Push** still works the same way.)
   Delete shows the same "Deleted … locally, not pushed yet" + **Push now**; messages without a pending change
   ("Already up to date", "Token saved", "Pushed") never show it.
   Below the repo screen (environments, keys, secret, Access) the header has **Sync** (no fingerprint) and, only
   while a local change waits ("Local changes not pushed" under the title), **Push**: same messages as the repo screen.
5. Mac:
   ```sh
   nv pull -p phonetest -e default
   ```
   Expected: `GREETING=hello-from-pixel`.
6. **Grant screen:** phonetest > default > **Grant access**. Each machine shows its access to `default`:
   machines without access come first and are tappable ("no access · tap to grant"); granted ones are greyed with
   "has access (v1, rsa-oaep-sha256)", "has access (hybrid v2, p256-ecdh)" or "has access (classical-v1, x25519)" (wrap
   scheme, then the machine's classical algorithm); tappable machines show what a grant will write ("host · p384 ·
   p384-ecdh · no access · will get a hybrid v2 wrap · tap to grant", or "will get a classical-v1 wrap" when the machine
   has no ML-KEM key); tapping granted ones does nothing; a machine the vault policy refuses
   (e.g. no ML-KEM under a hybrid policy) is greyed with the reason (e.g. "machine … needs `pqvolt machine upgrade`
   (vault policy: hybrid)"). This phone itself is not listed. A machine with a v1 wrap that can take hybrid shows
   **Re-wrap as v2**: tap it > fingerprint (if locked) > "Re-wrapped … as hybrid v2 on default locally, not pushed yet"
   + **Push now**; the row then shows "has access (hybrid v2)". In the test vault (everyone granted) expect only greyed
   rows; that is correct, not an empty grant list.
7. **Revoke (needs a spare machine; use a throwaway one, e.g. a second `NVOLT_CONFIG` home on the Mac joined and granted
   on `default`):** on the Access screen (header "Access to default"), rows with access have a checkbox. Tick the spare
   machine. **Revoke selected** (the only revoke button) > dialog **Revoke access?**: the machine list, **Rotate the
   key (recommended)** switched on, and the text says the key is rotated and every secret re-encrypted > **Revoke** >
   fingerprint (if locked). Expected: "Revoked <id> from default and rotated its key; pushed"; the row moves
   to "no access". On the Mac: `nv pull -p phonetest -e default` (as the Mac machine) still works after `nv sync`.
   Grant the spare machine again, tick it, **Revoke selected** > switch **Rotate the key (recommended)** off > the
   dialog shows a red warning that the removed machines still know the old key until you rotate > **Revoke**. Expected: "… without rotating (rotation pending);
   pushed" and a red "Rotation pending: <id>" banner on the Access screen and on the keys screen (also after reopening
   the repo). `nv status` on the Mac shows the same pending entry. A later **Revoke selected** (or `nv rotate -p
   phonetest -e default`, then Sync on the phone) clears the banner.
   Refusals come from the core verbatim, e.g. trying to remove every machine with access shows its "would leave no
   machine with access" error and nothing is pushed. This phone itself is never listed.

## 7. Negative checks

1. **Cancel the fingerprint:** GREETING > **Reveal** > **Cancel** on the prompt.
   Expected: "Fingerprint: cancelled. Nothing was unlocked." No value is shown, and the app keeps working.
2. **Read-only token:** make a second fine-grained token for `vanlid/nvolt-test-vault` with **Contents: Read-only**.
   Save it in Settings, change a value, then **Push**.
   Expected: an error containing "the GitHub token needs contents: write on this repo". Then put the read/write token back.
3. **Lock state:** the keys screen (phonetest > default) shows **Locked** and a disabled **Lock** button before the
   first Reveal. After a Reveal (fingerprint) go **Back** to the keys screen: **Unlocked**, Lock enabled. Tap **Lock**:
   **Locked**; the next **Reveal** asks for the fingerprint again.
4. **Background locks:** reveal a value, press Home, then come back.
   Expected: the value is gone and the keys screen shows **Locked**. **Reveal** asks for the fingerprint again,
   because the keys were zeroed when the app stopped.
5. **Screenshots blocked:** take a screenshot (Power + Volume down) in the app.
   Expected: "Can't take screenshot due to security policy" (or a black image). The app also shows blank in Recents.
6. **Rotate during the prompt:** GREETING > **Reveal**, and rotate the phone while the fingerprint prompt is showing.
   Expected: the prompt closes or stays, and either way you get a clean result: the value, or a "Fingerprint: …"
   message such as cancelled or sensor unavailable, or "environment is locked" (the rotation locked the vault while it was unlocking). The app never hangs longer than the prompt itself (at most 120 s).
   Rotating also locks the vault, so the next **Reveal** asks for the fingerprint again.
7. Optional, **sync conflict:** change GREETING on the phone (Save, no Push). On the Mac run
   `nv push -p phonetest -e default -k GREETING=from-mac-again`. On the phone tap **Push**.
   Expected: a message starting "sync conflict …" and a **Discard local changes** button. Nothing is force-pushed.
   **Discard local changes** > **Yes, discard** keeps the remote value.

Cleanup when done: `rm -rf ~/nvolt-phone-test ~/.nvolt-phone-test`. Revoke the test tokens on GitHub.
