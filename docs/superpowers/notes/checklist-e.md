# Checklist E: pqvolt on the iPhone (iOS app)

These are steps only you can do with the iPhone in hand. Run the Mac commands in Terminal on the Mac mini.
Use only the test vault `vanlid/nvolt-test-vault`. Never use `vanlid/secrets` for any of this.
Sideloadly and the Apple ID are yours to drive: the agent never touches them.

The rc2 app is `~/dev/work/out/rc2/pqvolt-ios.ipa` (rc1 was `~/dev/work/out/nvolt-ios.ipa`, 1002502, named Nvolt):
- App name **pqvolt** (new icon: a shield with a lattice and a bolt), bundle ID `dev.vanlid.pqvolt`,
  version 1.0.25.2 (1002503), unsigned.
- Sideloadly signs it with your free Apple ID.
- To rebuild it: `cd ~/dev/work/nvolt-pkcs11 && IPA_OUT=~/dev/work/out/rc2/pqvolt-ios.ipa scripts/ios-build.sh ipa`.
- The command-line tool is `pqvolt` in these steps (built in step 3; the old `nvolt` name still works as an alias).
- Build from the merged checkout `~/dev/work/nvolt-pkcs11` (branch `feat/hybrid-mobile`); the old `nvolt-e` worktree is stale.

### Updating from rc1 (Nvolt) to rc2 (pqvolt): fresh install, re-join once

rc2 renamed the app to pqvolt and changed the bundle ID from `com.vanlid.nvolt` to `dev.vanlid.pqvolt`. For iOS this
is a **different app**: it cannot see the old app's data or Keychain items (those are tied to the bundle ID).
1. **Delete the old Nvolt app first**: long-press **Nvolt** on the Home Screen > **Remove App** > **Delete App**.
   This also deletes its Keychain items (`nvolt-se-<id>`, `nvolt-pq-<id>`, the token).
2. On the Mac (step 3 Terminal), remove the old phone machine from the test vault: `~/dev/work/out/pqvolt machine rm wvanl-iphone-xxxxxxxx` (the binary built in step 3; or run step 3 first)
   (type `yes`). Otherwise it stays registered with a key that no longer exists.
3. Install pqvolt fresh (step 4), add the token and the repo again, and **join once** (step 5) under a new machine ID.
   Grant it again from the Mac (step 6).

The Keychain names inside the app did not change (`nvolt-se-<id>`, `nvolt-pq-<id>`), nor did the vault format:
only the app's identity changed.

## 1. iPhone prerequisites

1. Make sure Face ID is set up: Settings > Face ID & Passcode.
2. Turn on Developer Mode: Settings > Privacy & Security > **Developer Mode** > on, then restart and confirm.
   This is needed for any sideloaded, development-signed app. The switch only appears after the iPhone has been
   connected to a Mac running Xcode or Sideloadly once. If it is missing, do step 4 first and come back.
3. Connect the iPhone to the Mac mini by USB (or the same Wi-Fi once paired). When asked, tap **Trust This Computer**.

## 2. GitHub token (on github.com)

1. On github.com: Settings > Developer settings > Fine-grained tokens > **Generate new token**.
   - Repository access: **Only select repositories** > `vanlid/nvolt-test-vault` (only this one).
   - Permissions > Repository > **Contents: Read and write**. Nothing else.
   - Copy the token (`github_pat_...`).
## 3. Test vault on the Mac (skip if checklist D already did it)

Use a separate pqvolt home so nothing touches your real `~/.nvolt`, and build the CLI from this branch:

```sh
source ~/.zprofile
cd ~/dev/work/nvolt-pkcs11 && go build -o ~/dev/work/out/pqvolt ./cmd/pqvolt
export NVOLT_CONFIG=$HOME/.nvolt-phone-test
alias pqvolt=~/dev/work/out/pqvolt
mkdir -p ~/nvolt-phone-test && cd ~/nvolt-phone-test
```

The `go build` overwrites `~/dev/work/out/pqvolt` (a scratch binary, harmless). Keep this Terminal open: steps 6,
7.7, 10.4 and the cleanup use its `NVOLT_CONFIG` and `pqvolt` alias. In a new Terminal, run the `source`, `export`,
`alias` and `cd` lines again first.

If checklist D already created the vault, `vanlid/nvolt-test-vault` already has project `phonetest` with
`GREETING`. Only run the `export` / `alias` / `cd` lines, then go to step 4.
Otherwise:

```sh
pqvolt init --repo vanlid/nvolt-test-vault
pqvolt push -p phonetest -e default -k GREETING=hello-from-mac
```

Expected: init reports the repo cloned and this Mac's machine added. The push reports the secret encrypted, committed and pushed.

## 4. Install with Sideloadly (you, not the agent)

1. Open **Sideloadly** on the Mac. Drag `~/dev/work/out/rc2/pqvolt-ios.ipa` onto it, or click the IPA icon and choose that file.
2. Pick your iPhone in the device list.
3. Enter **your Apple ID** in Sideloadly yourself and click **Start**. Leave the bundle ID as it is (`dev.vanlid.pqvolt`):
   the Keychain items are tied to it (see step 11).
   Enter the Apple ID password / 2FA code when Sideloadly asks.
   Expected: "Done." The Home Screen shows **pqvolt** with the new shield-and-bolt icon.
4. On the iPhone: Settings > General > **VPN & Device Management** > under Developer App, tap your Apple ID > **Trust "<your Apple ID>"** > **Trust**.
5. Open **pqvolt**. Expected: the screen titled **pqvolt**, whose section "Vault repos" says "No repo yet". The footer says
   "No GitHub token yet".
6. Free Apple ID: the signature expires after **7 days**. Refresh it in Sideloadly before then: same IPA, same
   Apple ID, **Start**, or enable Sideloadly's auto-refresh. Step 11 checks that a refresh keeps your data.

## 5. App setup: token, repo, join

1. In the app: the gear icon (top right) opens **Settings**. Paste the token into **GitHub token** and tap **Save token**.
   Expected: "Token saved". The footer says "A token is stored on this iPhone." The token itself is never shown again.
   It is a Keychain item of this iPhone only (no Face ID needed to sync).
2. Tap **Back**.
3. App: in **Add repo**, type `https://github.com/vanlid/nvolt-test-vault` > **Add repo**.
   Expected: the entry `vanlid_nvolt-test-vault` appears, labelled "org vault".
   Or use the QR code instead of typing (step 5b).
   Only github.com repos are accepted in this release: a `https://gitlab.com/...` URL is refused with
   "Only github.com repositories can be added in this release (other git hosts come later). Use https://github.com/<owner>/<repo>."
4. Tap it. The screen syncs.
   Expected: "This iPhone" says "Not joined: this iPhone has no identity in this repo yet." Projects shows **phonetest**.
5. Tap **Join this iPhone**. The Join screen has a **Machine name** field.
   - Expected prefill: `wvanl-iphone` when at least two machines in the repo share the first segment `wvanl-`
     (e.g. your Mac and the Pixel). Otherwise it is `m-iphone`, the CLI default.
     The device word is the device model, lowercased: `iphone` on an iPhone, `ipad` on an iPad (`wvanl-ipad`),
     `ipod-touch` on an iPod. iOS gives apps only the model, not your device's own name.
     The same word is sent as the machine's hostname: in `machines/<id>.json`, `hostname` is `iphone` (or `ipad`).
     rc1 sent "iPhone" even from an iPad.
   - Edit check: type a `/` in the name. Expected: a red error below the field, and **Join** is disabled.
     Clear the name completely: same. Fix the name (e.g. back to `wvanl-iphone`).
   - Tap **Join**. There is no Face ID prompt: Join only creates the Secure Enclave key and seals.
   Expected:
   - The screen shows **This iPhone's machine ID** `<name>-XXXXXXX`, e.g. `wvanl-iphone-HdFPGJ+`: your name plus
     7 characters of the key fingerprint (base64, so mixed case and maybe `+` or `_`). Same rule as
     `pqvolt machine init --name`. Below, `wvanl-iphone-XXXXXXX` stands for this ID.
   - It says "Ask another machine to grant wvanl-iphone-XXXXXXX access to an environment:" with the
     `pqvolt machine grant …` command.
   - On GitHub the repo now has `machines/wvanl-iphone-XXXXXXX.json`.
   - The iPhone has one machine ID per repo it joins.

### 5a. A device without Face ID/Touch ID is refused before Join (rc2)

Join checks, without any prompt, that Face ID/Touch ID can be used **before** it creates a key, a Keychain item or
pushes anything. Without biometrics the device could join but never unlock.

Optional check, on any device without enrolled biometrics, e.g. the Apple Silicon Mac where Sideloadly installed
the app as `dev.vanlid.pqvolt.<team>` and has no Touch ID, or an iPad with no face/fingerprint enrolled.
Do not remove Face ID from your iPhone for this.
1. Add the repo, open it, tap **Join this iPhone** > **Join**.
2. Expected: "Not joined: this device has no Face ID/Touch ID; it can never unlock this vault's keys (<reason>).
   Nothing was created or pushed." The reason is a short phrase such as "biometry not available" or "no face or
   fingerprint enrolled".
3. On GitHub: **no** new `machines/…json`; the repo screen still says "Not joined". On the iPhone itself this check
   passes (step 5).

### 5b. Add the repo by QR code (rc2)

Needs the rc2 CLI (the step 3 `go build` from this branch). In the step 3 Terminal:

1. Without a token: `pqvolt mobile link --repo vanlid/nvolt-test-vault`.
   Expected: a QR code in the Terminal, then the repo `https://github.com/vanlid/nvolt-test-vault` and the link
   `nvolt://add?repo=…` (no token).
2. App: **Scan QR** (under Add repo on the start screen, or in Settings > Add from QR code).
   The first time iOS asks for the camera: "pqvolt uses the camera to scan the QR code from `pqvolt mobile link` to add a vault repo."
   Tap **Allow**. Point the camera at the Terminal.
   Expected: a sheet "Add from QR code" showing `https://github.com/vanlid/nvolt-test-vault` and "No token in this
   code: the token stored on this iPhone is kept." Nothing has been added yet: tap **Cancel** and check that the
   repo list did not change. Scan again and tap **Add repo**. Expected: "Added vanlid_nvolt-test-vault".
3. With a token: `nvolt run -p pqvolt-test -- pqvolt mobile link --repo vanlid/nvolt-test-vault --with-token` (token from vanlid/secrets project pqvolt-test; or `NVOLT_GITHUB_TOKEN=<your token> pqvolt mobile link --repo vanlid/nvolt-test-vault --with-token`)
   (or leave out the variable and paste the token at the hidden prompt). Expected: a WARNING that the QR code
   contains a secret. Scan it. Expected: the sheet shows the repo and **"token (hidden) will be stored"**; the
   token itself is never shown. Tap **Store token and add repo**. Expected: "Added … and saved the GitHub token".
   Settings says "A token is stored on this iPhone." Clear the Terminal afterwards (`clear`).
4. Bad code: scan any other QR code (e.g. a website's). Expected: "This is not a pqvolt QR code …". No sheet
   opens, and nothing changes (repos, token).
5. Denied camera: Settings > Privacy & Security > Camera > pqvolt off, then **Scan QR**. Expected: "No camera access"
   with a hint, no crash. Turn it back on.

## 6. Grant from the Mac CLI

In the same Terminal as step 3, using the ID shown on the iPhone:

```sh
pqvolt machine grant wvanl-iphone-XXXXXXX -p phonetest -e default
```

Answer `y`. Expected: "Access granted to wvanl-iphone-XXXXXXX" and "Changes committed and pushed".

## 7. Reveal with Face ID (first use)

1. App: **Back** to the repo screen (it syncs again) or tap **Sync**.
   Expected: "Joined as wvanl-iphone-XXXXXXX". The message at the bottom says what the sync did (rc2, same
   wording as Android): here "Updated: 1 new change(s) (latest: …)" because the grant commit was pulled.
   Tap **Sync** again. Expected: "Already up to date". After a local **Save** without Push it adds
   " · 1 local change(s) not pushed". A bare "Up to date" never appears any more.
2. Tap **phonetest** > **default**. Expected: the key list shows `GREETING` (names only) and a row **Locked** with **Unlock**.
3. Tap **GREETING** > **Reveal**.
   - The **first time**, iOS asks "Do you want to allow "pqvolt" to use Face ID?". The text is "Face ID unlocks your
     pqvolt vault keys." Tap **OK**.
   - Then Face ID runs.
   Expected:
   - **Exactly one** Face ID. No second prompt and no passcode sheet: the Keychain presence probe and the sealed
     seed read reuse the same authentication.
   - The value `hello-from-mac` is shown, with **Copy** / **Hide** and "Hidden again in 30 s.". The row says **Unlocked**.
   - After 30 s the value disappears.
4. **Copy**: paste it somewhere on the iPhone within 60 s. Expected: it pastes. After 60 s the clipboard is empty.
   It never reaches the Mac (Universal Clipboard is off for it).
5. Add: on the key list, below the keys, tap the **Add secret** button (rc2: a visible, labelled button, also on the
   iPad; the **+** at the top right does the same). Expected: the "Add secret" screen with **KEY_NAME** and **Value**.
   Go back without saving.
6. Edit: open **GREETING** again, type `hello-from-iphone` in **New value** > **Save**. Expected: "Saved GREETING locally. Push to publish it."
   Tap **Push now**. Expected: "Pushed".
   Below the repo screen the navigation bar has a Sync icon (no Face ID) and, only while a local change waits, a Push
   icon: same messages as the repo screen's buttons.
7. Mac, in the step 3 Terminal (`NVOLT_CONFIG` and the `pqvolt` alias set):
   ```sh
   pqvolt pull -p phonetest -e default
   ```
   Expected: `GREETING=hello-from-iphone`.
8. Optional, **grant from the phone**: on the key list > **Grant another machine…**.
   Expected (rc2): the screen shows each machine's access to phonetest/default:
   - "Can be granted": machines without access that can be granted. Only these can be selected.
   - "Cannot be granted": machines without access that the vault refuses, with the reason in orange (e.g.
     "… needs `pqvolt machine upgrade` (vault policy: hybrid)").
   - "Already have access": greyed, with the wrap scheme and the machine key's classical scheme, e.g.
     "has access (hybrid v2, p256-ecdh)", "has access (v1, rsa-oaep-sha256)" or, for an EC/X25519 machine
     without ML-KEM in a classical vault, "has access (classical-v1, x25519)". The Mac is here, so there is no
     re-grant. If a machine's wrap is v1 or classical-v1 and it has ML-KEM, there is a **Re-wrap … as v2 and push** row.
     Tapping it unlocks (Face ID if locked), re-wraps and pushes: "Re-wrapped … as v2 on phonetest/default and pushed",
     and the row then says "has access (hybrid v2, …)".
   - Machines without access show the classical scheme a grant would use at the end of their grey line, e.g.
     "Pixel · p256 + ML-KEM · p256-ecdh" (key types: rsa, p256, p384, p521, x25519).
   If a machine is in "Can be granted": tap it (Face ID the first time). Expected: "Granted … locally. Push to
   publish it." with **Push now**, and it moves to "Already have access". Several taps, then one **Push now**.
9. Optional, **revoke from the phone** (rc2). Use a machine you can spare and re-grant afterwards, e.g. the Pixel
   from checklist D (`wvanl-pixel-…`), never the Mac of step 3 (it must keep access). Below it is called `<spare>`.
   - Grant screen > "Already have access": tap the circle next to the spare machine. Expected: a red checkmark (several can be
     selected; this iPhone itself is never listed).
   - **Revoke selected** (the only revoke button) > the sheet **Revoke access?** lists the machine, with **Rotate the
     key (recommended)** on. Switch it OFF: the text turns red and says the machine "will lose access … but its key is
     NOT rotated: the removed machines still know the old key until you rotate". Tap **Revoke**; Face ID if locked.
     Expected: "Revoked … without rotating (rotation pending) and pushed", and an orange **Rotation pending: <spare>**
     banner on the Grant screen and the key list. It is still there after **Sync**; `pqvolt status` on the Mac shows it too.
   - Re-grant the spare machine from the Mac, Sync, select it again > **Revoke selected** > the sheet (switch on by
     default) says the key is rotated > **Revoke**. Expected: "Revoked …, rotated its key and pushed"; the banner
     is gone; **Reveal** still works (this iPhone stays unlocked with the new key); `pqvolt pull` on the Mac still works.
   - A refusal is shown verbatim, e.g. revoking the last other holder where nobody would keep access:
     "revoke: no machine would keep access to default".
   Afterwards re-grant `<spare>` from the Mac (`pqvolt machine grant <spare> -p phonetest -e default`).

### 7a. About and license (rc2)

Settings > About. Expected, exactly: "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.", a link **github.com/vanlid/nvolt-pkcs11 (issues go here)** that opens that page, **License** (the
full MIT with Commons Clause text, starting "MIT License with Commons Clause", with both "Copyright (c) 2025
nvolt.io" and "Portions Copyright (c) 2025-2026 vanlid"), and Version `1.0.25.2 (1002503)`.

## 8. Background re-locks

1. Reveal `GREETING` again (Face ID).
2. Swipe up to the app switcher. Expected: the pqvolt card shows only the lock cover, with no value.
3. Go to the Home Screen, then open pqvolt again.
   Expected: the value is gone and the row says **Locked**. **Reveal** asks for Face ID again, because the master keys were zeroed.

## 9. Negative checks

1. **Cancel Face ID:** **Reveal**, then cancel the prompt (look away, then tap **Cancel**).
   Expected: "Face ID cancelled. Nothing was unlocked." No value is shown and nothing scary appears.
2. **Bad token:** Settings > paste `github_pat_invalid` > **Replace token**. Then go to the repo and tap **Sync**.
   Expected:
   - A message with "GitHub token missing or invalid" (or "has no access").
   - An **Open Settings** button that opens Settings. The app does not crash.
   Put the real token back.
3. **Read-only token:** make a second fine-grained token for `vanlid/nvolt-test-vault` with **Contents: Read-only**.
   Save it, change a value, then **Push**.
   Expected: an error containing "the GitHub token needs contents: write on this repo", plus **Open Settings**.
   Put the read/write token back.
4. Optional, **sync conflict:** change GREETING on the phone (**Save**, no Push). On the Mac run
   `pqvolt push -p phonetest -e default -k GREETING=from-mac-again`. On the phone, tap **Push**.
   Expected: a message starting "sync conflict …" with **Discard local changes** and **Retry**. Nothing is force-pushed.
   **Discard local changes** > confirm keeps the remote value.

## 10. Face ID re-enrolment (needs confirming on a device)

The Secure Enclave key is `biometryCurrentSet`: changing the enrolled face invalidates it.

1. Settings > Face ID & Passcode > **Reset Face ID**, then **Set Up Face ID** again.
2. App: phonetest > default > GREETING > **Reveal** (Face ID).
   Expected: no cryptic error, but a message like "The device key for wvanl-iphone-XXXXXXX is gone (Face ID was changed,
   …)". It includes "Afterwards, on another machine: pqvolt machine rm wvanl-iphone-XXXXXXX" and a **Re-join this iPhone** button.
   **Note what the message says exactly**: this mapping is not confirmed on hardware yet (task 2 concern).
   If you see a different error instead, copy its text into the report.
3. Tap **Re-join this iPhone**, keep or edit the name, then **Join**. Expected: a **new** machine ID
   (`<name>-XXXXXXX`; an rc1 phone gets the new form here).
4. Mac, in the step 3 Terminal (`NVOLT_CONFIG` and the `pqvolt` alias set): `pqvolt machine rm wvanl-iphone-<old>`. It asks
   "(yes/no)": type the full word `yes` (a plain `y` cancels). Then
   `pqvolt machine grant wvanl-iphone-<new> -p phonetest -e default` and answer `y`.
5. Phone: **Sync**, then **Reveal** works again.

## 11. Seven-day re-sign keeps the Keychain items

1. When Sideloadly refreshes the app (step 4.6, same Apple ID, same bundle ID `dev.vanlid.pqvolt`), open pqvolt.
2. Expected: the repo is still there and still "Joined as …". **Reveal** works with one Face ID, with no re-join.
   The Keychain items `nvolt-se-<id>` / `nvolt-pq-<id>` and the token survived, because the team and bundle ID are the same.
3. If you ever install it under another bundle ID or Apple ID, it is a different app with its own empty Keychain.
   The repo would also be missing (its data is app-private), so you would join again from scratch.
   The old `com.vanlid.nvolt` (Nvolt, rc1) install keeps its items until it is deleted.

## 11a. iPad: the app runs natively (rc2 item 23 B)

From rc2 the app is built for iPhone **and** iPad (TARGETED_DEVICE_FAMILY "1,2"). Before, the iPad ran the iPhone
app in compatibility mode (a phone-sized window), which is why it joined with the hostname "iPhone".
- Reinstalling: switching the device family does **not** change the bundle ID (`dev.vanlid.pqvolt`). Installing the
  new IPA with Sideloadly over an existing rc2 install on the iPad is an in-place update: the repo, the token and the
  Keychain items stay, and an iPad already joined keeps its machine ID (stored IDs are never recomputed, so an iPad
  joined as `…-iphone-…` keeps that name; re-join only if you want a `…-ipad-…` ID).
- Expected on the iPad: the app fills the screen (no iPhone-sized window, no 2x button). It rotates to all four
  orientations; the iPhone stays portrait only. It also works in Split View / Slide Over / a resized window
  (then it uses the narrow iPhone layout). Texts say "this iPad" instead of "this iPhone". On a full-screen
  iPad the lists are a centered column (about 720 points wide), not stretched across the screen.
- Join on the iPad prefills `<prefix>-ipad` (or `m-ipad`) and sends the hostname `ipad`.
- **Scan QR** on the iPad, in portrait and landscape: the camera preview is upright in both (the sheet is a
  centered card on the iPad), and a code from `pqvolt mobile link` is read.
- Face ID / Touch ID on the iPad: Join refuses an iPad without enrolled biometrics (step 5a); with Touch ID or
  Face ID enrolled, Reveal works as on the iPhone (one prompt).

## 12. Device-only hardware tests (optional, needs Xcode signing)

`NvoltDeviceTests` checks the Secure Enclave ECDH against software and the Keychain seal round trip on the real
hardware. The simulator cannot run it. It needs a development-signed build from Xcode with **your own** free team.

1. Xcode > Settings > **Accounts** > add your Apple ID (you, not the agent). Note your Personal Team.
2. `cd ~/dev/work/nvolt-pkcs11 && scripts/ios-build.sh project`, then `open mobile/ios/Nvolt.xcodeproj`.
3. For the targets **Nvolt** (product pqvolt) and **NvoltDeviceTests**: Signing & Capabilities > **Automatically manage signing** on >
   Team = your Personal Team. Do not commit these changes: the project is generated and git-ignored anyway.
4. Pick the scheme **NvoltDevice** and your iPhone as the destination, then **Product > Test** (⌘U).
   - `testSEECDHMatchesSoftware` and `testKeychainSealRoundTrip` each ask for **one** Face ID.
   - Expected: both pass. The second test also asserts that the presence probe shows no prompt.
5. This replaces the Sideloadly install with the Xcode build: same bundle ID and team, so the app data stays.
   Reinstall the IPA with Sideloadly afterwards (step 4).
   A free account allows only a few app IDs per week; the test bundle uses one more.

Cleanup when done:
- `rm -rf ~/nvolt-phone-test ~/.nvolt-phone-test`.
- Revoke the test tokens on GitHub.
- On the Mac, in the step 3 Terminal, run `pqvolt machine rm <id>` for each `wvanl-iphone-…` you no longer use.
  Type the full word `yes` at the prompt.
