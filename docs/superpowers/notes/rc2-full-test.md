# rc2 full test (v1.0.25.2-rc2)

The one test run for rc2: nobody tests rc2 separately. Work top to bottom, tick each box, note anything
odd in section 10. Every command was checked against `--help` of the test build
(`pqvolt v1.0.25.2-dev.426.g6898064`, feat/hybrid-mobile at 6898064). Strings in "quotes" are what the
build prints (taken from the code, the build's own output on the Mac, or the swtpm runs). If the wording
differs a little but the meaning is the same, tick it and note it.

Artifacts: `~/dev/work/out/rc2/` (apps, `SHA256SUMS`) and `~/dev/work/out/rc2/tpm2/` (CLI test builds;
its `README.txt` has the build notes and the same PC/VM/WSL commands in long form). These are dev-version
builds of exactly the rc2 content; the release workflow rebuilds them when rc2 is cut (section 9 checks
the published assets).

Contents: 0 Prerequisites and safety · 1 Mac · 2 PC (TPM, YubiKey) · 3 WSL · 4 Hyper-V Linux VM ·
5 Pixel · 6 iPad/iPhone · 7 Grants across all schemes · 8 Policy refusals and old builds ·
9 Signer service (optional) · Items 25/24/27 · 10 Results

---

## 0. Prerequisites and safety

Read once; these rules apply to every section.

- [ ] **Test vault only:** `vanlid/nvolt-test-vault`. **Never `vanlid/secrets`**, never a work repo. Every
  `join`/`init --repo` below names the test vault explicitly.
- [ ] **Scratch homes only:** every command runs with `NVOLT_CONFIG` pointing at a new scratch folder. Never
  run the test builds against your real `~/.nvolt` (`%USERPROFILE%\.nvolt`). If a shell loses the variable,
  stop and set it again before the next command.
- [ ] **Clear stray variables** in every new shell: `PQVOLT_*` overrides `NVOLT_*` (pqvolt copies each
  non-empty `PQVOLT_<X>` onto `NVOLT_<X>` at start), so a left-over `PQVOLT_CONFIG` would win over the
  scratch `NVOLT_CONFIG`.
  - Mac/WSL/VM: `env | grep -E '^(PQVOLT|NVOLT)_|^WOLFPKCS11_'` must print nothing before you set the
    scratch values (`unset <name>` for each line).
  - PowerShell: `Get-ChildItem Env: | ? Name -match '^(PQVOLT|NVOLT)_|^WOLFPKCS11_'` must print nothing
    (`Remove-Item Env:<name>`).
- [ ] **YubiKey slot 9D is never written.** No `ykman piv keys generate/import 9d`, no `pqvolt pkcs11 import`
  to the YubiKey (pqvolt refuses `pkcs11 generate` on any PIV/Yubico token anyway). Always pass the explicit
  `--pkcs11-uri` of the key you mean. Before section 2: `ykman piv info > yk-before.txt` and
  `ykman fido credentials list > fido-before.txt` (FIDO2 PIN). Section 2.Y.9 compares.
- [ ] **TPM token store backup:** the rc2 TPM module (wolfPKCS11 2.2) rewrites a 2.1 token store one way.
  pqvolt makes its own backup (one line, section 2.T1), but copy the existing test store by hand first:
  `Copy-Item -Recurse "$env:USERPROFILE\.nvolt-c-test\pkcs11" "$env:USERPROFILE\pkcs11-c-test-manual"`.
  Your real `%USERPROFILE%\.nvolt\pkcs11` is never opened as long as `NVOLT_CONFIG` is set.
- [ ] **Token store path <= 64 characters** (wolfPKCS11 2.2 silently drops key changes above that; pqvolt
  refuses with "TPM token store path too long"). Keep homes short (`C:\Users\<you>\.pq-p256`). Check each
  new TPM home: `("$env:NVOLT_CONFIG\pkcs11").Length` (PowerShell) / `echo -n "$NVOLT_CONFIG/pkcs11" | wc -c`.
  Leave `WOLFPKCS11_TOKEN_PATH` unset except in step 2.T5.
- [ ] **Windows TPM PIN:** use a long token PIN (the Windows module hashes the PIN with unsalted SHA-256, as
  rc1 did; decision pending). The Linux modules use scrypt.
- [ ] **Git identity for vault commits** (the Mac's `~/.gitconfig` has none). In every Mac shell:
  `export GIT_AUTHOR_NAME=pqvolt-test GIT_AUTHOR_EMAIL=pqvolt-test@localhost GIT_COMMITTER_NAME=pqvolt-test GIT_COMMITTER_EMAIL=pqvolt-test@localhost`.
  On the PC/VM `git config --global user.email` must print something (else set the same four variables).
  `ssh -T git@github.com` must greet you on every machine that joins the org vault.
- [ ] **Working directory:** run org-vault commands from a folder **without** `.nvolt` (a `./.nvolt` in the
  current directory takes precedence over the org vault). Sections 1/7/8 use `~/pqtest/keys`; only WSL (section 3)
  and step 1.9 use local vaults on purpose.
- [ ] **`run` does not git-pull** (only `pull`, `push`, `sync`, `rotate`, `machine …` and `vault policy` do).
  After another home or device granted you, run `pqvolt pull -p <project> -e <env>` once in the grantee home
  before `run`.
- [ ] **File hashes.** Mac: `cd ~/dev/work/out/rc2 && shasum -a 256 -c SHA256SUMS` -> every line `OK`. Test builds
  (Mac `shasum -a 256 <file>`, PowerShell `Get-FileHash <file> -Algorithm SHA256`, Linux `sha256sum <file>`):

  The current hashes are in `~/dev/work/out/rc2/README.md` and `SHA256SUMS` (written at build time; the
  README also names the exact commit). Compare each file against them.

- [ ] **Version:** `<binary> version` shows `v1.0.25.2-dev.426.g6898064` under the pqvolt banner.
- [ ] **Vault state:** the test vault's policy is `hybrid` today and still lists the rc1 phones
  (`wvanl-pixel-1dc14f18`, `wvanl-iphone-4672ac1e`). Step 1.3 sets the policy to v1, step 2.H removes the
  old phones, section 8 tests hybrid again.

Names used below (all machine IDs are `<name>-<7 chars of the key fingerprint>`; write each one down):

| Where | Home (`NVOLT_CONFIG`) | Key | Role |
|---|---|---|---|
| Mac | `~/.pq/m-ed`, `m-rsa2k`, `m-rsa3k`, `m-rsa4k`, `m-p256`, `m-p384`, `m-p521` | SSH test keys | the 7 grantees of section 7 (`m-ed` also the Mac file-key granter) |
| Mac | `~/.pq/m-edpp`, `m-rsapp`, `m-ecpp` | passphrase SSH keys | passphrase checks |
| Mac | `~/.pq/m-se`, `~/.pq/m-kc`, `~/.pq/m-spare`, `~/.pq/m-t1..t3` | SE / file keys | Secure Enclave, keychain sealer, revoke targets |
| PC | `.nvolt-c-test` (exists, RSA TPM, `m-Gigabyte-jcgTChP`), `.pq-p256`, `.pq-p384`, `.pq-fresh`, `.pq-yk`, `.pq-yk2`, `.pq-yk9d` | TPM / YubiKey | |
| WSL | `~/pqtest/home-*` | SSH test keys | local vault |
| VM | `~/.pq-vm`, `~/.pq-vm-rsa`, `~/.pq-vm-emb` | vTPM | |

---

## 1. Mac (file keys + SSH import, Secure Enclave, keychain sealer, vault commands)

Terminal on the Mac mini, one shell for the whole section:

```sh
source ~/.zprofile
R=~/dev/work/out/rc2; P=$R/tpm2/mac/pqvolt
pq() { local h=$1; shift; NVOLT_CONFIG=~/.pq/$h "$P" "$@"; }      # pq <home> <command...>
export GIT_AUTHOR_NAME=pqvolt-test GIT_AUTHOR_EMAIL=pqvolt-test@localhost GIT_COMMITTER_NAME=pqvolt-test GIT_COMMITTER_EMAIL=pqvolt-test@localhost
mkdir -p ~/.pq ~/pqtest/keys
```

(If copied via a browser: `xattr -d com.apple.quarantine $R/tpm2/mac/*`.)

### 1.1 Test SSH keys (never your real keys)

```sh
cd ~/pqtest/keys
for n in ed spare t1 t2 t3; do ssh-keygen -q -t ed25519 -N '' -C pqtest -f $n; done
ssh-keygen -q -t rsa -b 2048 -N '' -C pqtest -f rsa2k
ssh-keygen -q -t rsa -b 3072 -N '' -C pqtest -f rsa3k
ssh-keygen -q -t rsa -b 4096 -N '' -C pqtest -f rsa4k
ssh-keygen -q -t ecdsa -b 256 -N '' -C pqtest -f p256
ssh-keygen -q -t ecdsa -b 384 -N '' -C pqtest -f p384
ssh-keygen -q -t ecdsa -b 521 -N '' -C pqtest -f p521
ssh-keygen -q -t ecdsa -b 256 -N '' -C pqtest -f kc
ssh-keygen -q -t ed25519 -N pq-test-pass -C pqtest -f edpp
ssh-keygen -q -t rsa -b 3072 -N pq-test-pass -C pqtest -f rsapp
ssh-keygen -q -t ecdsa -b 384 -N pq-test-pass -C pqtest -f ecpp
shasum -a 256 * > ~/pqtest/keys.sha256
```

- [ ] 1.1 15 private keys + `.pub` files exist.

### 1.2 SSH key as machine identity, join the test vault

```sh
for n in ed rsa2k rsa3k rsa4k p256 p384 p521; do pq m-$n machine init --name mac-$n --privkey ~/pqtest/keys/$n; done
```

- [ ] 1.2a For each: "✓ Machine initialized from your SSH key", "Key type: x25519 (from ssh-ed25519)" (ed) /
  "rsa (from ssh-rsa)" / "p256|p384|p521 (from ecdsa-sha2-nistp…)", "(referenced in place, not copied)",
  "The same key is now used for SSH and the vault." and the `rebind --software --privkey` hint.
- [ ] 1.2b `ls ~/.pq/m-ed` has `private_key.pem` as a **directory** with `README-pqvolt.txt` (makes old builds
  fail closed instead of creating a new identity).

```sh
for n in ed rsa2k rsa3k rsa4k p256 p384 p521; do pq m-$n join vanlid/nvolt-test-vault; done
pq m-ed machine list
```

- [ ] 1.2c Each join adds its machine and pushes; `machine list` shows the seven `mac-*` IDs. Note them:
  `for n in ed rsa2k rsa3k rsa4k p256 p384 p521; do jq -r .id ~/.pq/m-$n/machines/machine-info.json; done | tee ~/pqtest/grantees.txt`
- [ ] 1.2d `jq 'has("key_source"), .key_source.path' ~/.pq/m-ed/orgs/vanlid/nvolt-test-vault/machines/$(head -1 ~/pqtest/grantees.txt).json`
  -> the vault copy has **no** local `path` (null).

### 1.3 Vault policy to v1

```sh
pq m-ed vault policy                       # "min_scheme: hybrid"
pq m-ed vault policy --min-scheme v1       # committed and pushed
pq m-ed vault policy                       # "min_scheme: v1"
```

- [ ] 1.3 Policy is v1. (If it refuses for any reason, run the same from the PC's `.nvolt-c-test` home.)

### 1.4 Passphrase-protected SSH keys

```sh
pq m-edpp machine init --name mac-edpp --privkey ~/pqtest/keys/edpp     # prompt: "Enter passphrase for …"
pq m-rsapp machine init --name mac-rsapp --privkey ~/pqtest/keys/rsapp  # type a WRONG passphrase 3 times
pq m-rsapp machine init --name mac-rsapp --privkey ~/pqtest/keys/rsapp  # now the right one
pq m-ecpp machine init --name mac-ecpp --privkey ~/pqtest/keys/ecpp </dev/null
NVOLT_SSH_KEY_PASSPHRASE=pq-test-pass pq m-ecpp machine init --name mac-ecpp --privkey ~/pqtest/keys/ecpp </dev/null
for n in edpp rsapp ecpp; do pq m-$n join vanlid/nvolt-test-vault; done   # hidden prompt each (once per command)
```

- [ ] 1.4a Hidden prompt, nothing echoed; wrong 3x -> "Bad passphrase, try again for …" twice, then
  "wrong passphrase for ssh key … (3 attempts)", nothing created.
- [ ] 1.4b Without a terminal and without the variable: "a passphrase is needed but stdin is not a terminal
  (set NVOLT_SSH_KEY_PASSPHRASE for non-interactive use)". With the variable and `</dev/null`: works.
- [ ] 1.4c At a terminal the variable is ignored (you are asked anyway).

### 1.5 Mac file-key granter row (env `schemes/by-mac`)

```sh
pq m-ed push -p schemes -e by-mac -k WHO=by-mac
for id in $(tail -n +2 ~/pqtest/grantees.txt) $(jq -r .id ~/.pq/m-{edpp,rsapp,ecpp}/machines/machine-info.json); do
  echo y | pq m-ed machine grant $id -p schemes -e by-mac; done
for n in rsa2k rsa3k rsa4k p256 p384 p521; do pq m-$n pull -p schemes -e by-mac; done
for n in edpp rsapp ecpp; do pq m-$n pull -p schemes -e by-mac; done          # one prompt each
NVOLT_SSH_KEY_PASSPHRASE=pq-test-pass pq m-edpp run -p schemes -e by-mac -c 'echo $WHO ${NVOLT_SSH_KEY_PASSPHRASE:-scrubbed}' </dev/null
```

- [ ] 1.5a Each grant: "✓ Access granted to <id>"; every pull prints `WHO=by-mac`.
- [ ] 1.5b The last line prints `by-mac scrubbed` (`run` never passes the passphrase or PIN variables on).
- [ ] 1.5c Wrap schemes (section 7 checks all envs the same way):
  `(cd ~/.pq/m-ed/orgs/vanlid/nvolt-test-vault/schemes/wrapped_keys/by-mac && for f in *.json; do echo "$f $(jq -r '[(.version//1),(.scheme//"v1"),(.classical.alg//"-")]|@tsv' $f)"; done)`
  -> rsa* `1 v1 -`; p256/p384/p521 `2 classical-v1 p256-ecdh|p384-ecdh|p521-ecdh`; ed/edpp `2 classical-v1 x25519`.
- [ ] 1.5d `shasum -a 256 -c ~/pqtest/keys.sha256` -> all OK (pqvolt never changed a key file).

### 1.6 Secure Enclave machine (keep `pqvolt-se` next to `pqvolt`)

```sh
$R/tpm2/mac/pqvolt-se version                                  # {"version":"1"}
pq m-se machine init --key-type p256 --secure-enclave --name mac-se
pq m-se join vanlid/nvolt-test-vault
pq m-x machine init --key-type p384 --secure-enclave           # refusal check in a throwaway home
pq m-se machine upgrade
pq m-se machine upgrade --publish-sealed
```

- [ ] 1.6a init: "Machine initialized (Secure Enclave, hybrid)", key type p256 (Secure Enclave); one
  keychain item `nvolt-pq` / `<mac-se id>` is created.
- [ ] 1.6b `--key-type p384`: "unknown --key-type "p384" (rsa or p256)" (the SE holds P-256 only).
- [ ] 1.6c `machine upgrade`: already has its ML-KEM key, nothing to upgrade. `--publish-sealed` on the Secure Enclave
  machine prints the same "already has its ML-KEM key ... nothing to upgrade" message (it was created hybrid by
  `machine init`); the "keychain seed not exportable" refusal is seen on the keychain-sealed machine (1.7).
- [ ] 1.6d SE granter row: `pq m-se push -p schemes -e by-se -k WHO=by-se`, then
  `for id in $(cat ~/pqtest/grantees.txt); do echo y | pq m-se machine grant $id -p schemes -e by-se; done`
  -> 7x "Access granted". (Reading is checked in section 7.)

### 1.7 Keychain sealer on a file-key machine

```sh
pq m-kc machine init --name mac-kc --privkey ~/pqtest/keys/kc && pq m-kc join vanlid/nvolt-test-vault
pq m-kc machine upgrade --sealer keychain
pq m-kc machine upgrade --publish-sealed
```

- [ ] 1.7 upgrade: "upgraded: pq SHA256:… (sealer keychain)"; `--publish-sealed`: refused (keychain seed not
  exportable). Cleanup at the end of the test (10.C).

### 1.8 Status, rotate, revoke

```sh
for n in t1 t2 t3 spare; do pq m-$n machine init --name mac-$n --privkey ~/pqtest/keys/$n && pq m-$n join vanlid/nvolt-test-vault; done
T1=$(jq -r .id ~/.pq/m-t1/machines/machine-info.json)
T2=$(jq -r .id ~/.pq/m-t2/machines/machine-info.json)
T3=$(jq -r .id ~/.pq/m-t3/machines/machine-info.json)
for id in $T1 $T2 $T3; do echo y | pq m-ed machine grant $id -p schemes -e by-mac; done
pq m-ed status
pq m-ed machine rm $T1 $T2                 # type: yes
pq m-ed machine rm --no-rotate $T3         # type: yes
pq m-ed status
pq m-ed rotate -p schemes -e by-mac
pq m-ed status
pq m-p384 pull -p schemes -e by-mac
```

- [ ] 1.8a First `status`: a policy line (v1) and access cells `v1` (RSA) / `classical` (classical-v1, no ML-KEM; item 25 F) /
  `v2` (hybrid).
- [ ] 1.8b `machine rm $T1 $T2`: asks "(yes/no)", then "Master key rotated once in: schemes/by-mac" and one
  commit + push; both machine files gone.
- [ ] 1.8c `--no-rotate`: "WARNING: Key rotation pending: …"; `status` shows
  "⚠ Rotation pending: schemes/by-mac: removed <T3> (<date> by <mac-ed id>) can still decrypt with the old key;
  run `pqvolt rotate -p schemes -e by-mac`" (project prefix as printed).
- [ ] 1.8d After `rotate`: no pending line; grantees still read (`WHO=by-mac`).
- [ ] 1.8e Refusal: `pq m-ed machine rm $(jq -r .id ~/.pq/m-ed/machines/machine-info.json)` is refused
  (removing the current machine).

### 1.9 Optional: tampered sealed seed (local vault, no GitHub)

```sh
mkdir -p ~/pqtest/tamper && cd ~/pqtest/tamper
NVOLT_CONFIG=~/pqtest/ta "$P" machine init --name ta --privkey ~/pqtest/keys/t1   # reuse is fine: other vault
NVOLT_CONFIG=~/pqtest/ta "$P" init && NVOLT_CONFIG=~/pqtest/ta "$P" push -k T=1
NVOLT_CONFIG=~/pqtest/tb "$P" machine init --name tb --privkey ~/pqtest/keys/t2 && NVOLT_CONFIG=~/pqtest/tb "$P" init
for h in ta tb; do NVOLT_CONFIG=~/pqtest/$h "$P" machine upgrade --sealer software --publish-sealed; done
A=$(jq -r .id ~/pqtest/ta/machines/machine-info.json); B=$(jq -r .id ~/pqtest/tb/machines/machine-info.json); M=.nvolt/.nvolt/machines
jq --argjson s "$(jq .pq.sealed_seed $M/$B.json)" '.pq.sealed_seed=$s' $M/$A.json > x && mv x $M/$A.json
rm ~/pqtest/ta/pq/$A.sealed; jq 'del(.pq.sealed_seed)' ~/pqtest/ta/machines/machine-info.json > x && mv x ~/pqtest/ta/machines/machine-info.json
NVOLT_CONFIG=~/pqtest/ta "$P" run -c 'echo $T'
cd ~/pqtest/keys                                                          # back out of the local vault
```

- [ ] 1.9 Refused: "… published copy: seal: sealed seed belongs to machine "<tb id>", not "<ta id>"".

---

## 2. PC (Windows 11): TPM and YubiKey

PowerShell, normal user, in the folder with the copied `tpm2` files.

```powershell
Get-FileHash .\pqvolt-windows-amd64.exe -Algorithm SHA256     # compare with ~/dev/work/out/rc2/README.md
$exe = ".\pqvolt-windows-amd64.exe"
& $exe version                                                # v1.0.25.2-dev.426.g6898064
$TPMPIN = "<the .nvolt-c-test token PIN>"     # use the SAME PIN for every new TPM store below
$PIVPIN = "<YubiKey PIV PIN>"                 # 3 wrong tries lock the PIV: always switch with Home
function Home($h, $pin) { $env:NVOLT_CONFIG = "$env:USERPROFILE\$h"; $env:NVOLT_PKCS11_PIN = $pin; "$env:NVOLT_CONFIG"; ("$env:NVOLT_CONFIG\pkcs11").Length }
```

`Home` sets the scratch home and the matching PIN together, so a TPM PIN never goes to the YubiKey or the
other way round, and prints the token store path length (must be <= 64).

The 3x20 loop, used several times (each iteration is a new process doing a full unwrap):

```powershell
function Loop60($proj = "wintest", $key = "GREETING", $want = "hello-from-tpm") {
  $fail = 0; $errs = @()
  1..3 | % { $r = $_; 1..20 | % {
    $out = & $exe run -p $proj -e default -- cmd /c "echo %$key%" 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $out -notmatch [regex]::Escape($want)) { $fail++; $errs += "round $r run $_ (exit $LASTEXITCODE):`n$out" } }
    "round $r done, failures so far: $fail" }
  "TOTAL FAILURES: $fail / 60"; $errs | Select-Object -First 5 }
```

### 2.T TPM

**T1. Existing RSA TPM machine (rc1-era token store) — backup line**

```powershell
Home .nvolt-c-test $TPMPIN
& $exe pkcs11 list
& $exe pkcs11 list
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
Loop60
```

- [ ] T1a The **first** command prints exactly one line: "Backed up your TPM token store to
  …\.nvolt-c-test\pkcs11.backup-wolfpkcs11-2.1-<YYYYMMDD>. wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and
  older cannot use the token afterwards (to go back, restore that folder)." The folder exists, and
  `…\pkcs11.backup-done` too. The second `pkcs11 list` prints no such line.
- [ ] T1b `pkcs11 list`: "Module: built-in TPM (wolfPKCS11)" with "Path: embedded" and a "TPM:" line
  (manufacturer/firmware); token `wolfPKCS11` "<- used by this machine"; "RSA-2048  id 01" "<- this machine's
  key", usable by pqvolt: yes (rsa-oaep-sha256); `NVOLT_CONFIG=` shown on top. **No ykman hint under the TPM.**
- [ ] T1c `run` prints `hello-from-tpm`. `Loop60` -> "TOTAL FAILURES: 0 / 60" (rc1 had 6/60 here).
  The loop needs PIN mode env: `Select-String pin_mode "$env:NVOLT_CONFIG\machines\machine-info.json"` should
  say `"env"` (as for the item 16 acceptance run on this home); with `"prompt"` every run asks for the PIN.
- [ ] T1d Optional: rc1's `nvolt.exe` (v1.0.25.2-rc1) on this home now fails to use the token (one-way
  format). Restoring is not needed for the test.

**T2. New P-256 TPM machine (default for new TPM keys), classical-only v1**

```powershell
Home .pq-p256 $TPMPIN                                  # new, empty; prints the length (<= 64)
& $exe pkcs11 list
& $exe pkcs11 generate --pkcs11-module embedded --token wolfPKCS11 --pkcs11-pin-mode env
& $exe pkcs11 generate --pkcs11-module embedded --token wolfPKCS11 --pkcs11-pin-mode env
& $exe pkcs11 list
& $exe machine init --pkcs11 --pkcs11-module embedded --pkcs11-uri "pkcs11:token=wolfPKCS11;id=%01;type=private" --pkcs11-pin-mode env
& $exe join vanlid/nvolt-test-vault
```

- [ ] T2a First list: "no key yet" and only the TPM hint (`pqvolt pkcs11 generate --pkcs11-module embedded
  --token wolfPKCS11`, with the default and `--key-type` choices). No backup line (new store).
- [ ] T2b generate: "Created EC P-256 key (p256-ecdh) … id=01" and "EC P-256 is the default for new keys on
  this token; pass --key-type to choose another". Second generate: refused "token "wolfPKCS11" already holds
  a key; pqvolt only generates on an empty token and never adds to or replaces existing keys …".
- [ ] T2c list: "EC (curve hidden until login)  id 01", usable "p256-ecdh/p384-ecdh (curve shown after login)".
  `& $exe pkcs11 list -v` (PIN) shows EC P-256.
- [ ] T2d machine init: key type p256, works in v1 vaults without an ML-KEM key. join: note the ID (`<tpm256-id>`).

Grant from the RSA machine, then read:

```powershell
Home .nvolt-c-test $TPMPIN; "y" | & $exe machine grant <tpm256-id> -p wintest -e default
Home .pq-p256 $TPMPIN
& $exe pull -p wintest -e default          # git-pulls the grant; GREETING=hello-from-tpm
Loop60
```

- [ ] T2e Wrap is classical-only: `Get-Content "$env:NVOLT_CONFIG\orgs\vanlid\nvolt-test-vault\wintest\wrapped_keys\default\<tpm256-id>.json" | Select-String scheme,alg`
  -> `"scheme": "classical-v1"`, `"alg": "p256-ecdh"`. `Loop60` -> 0 / 60.

**T3. TPM P-256 granter row (env `schemes/by-tpm256`)** (copy `~/pqtest/grantees.txt` from the Mac first)

```powershell
& $exe push -p schemes -e by-tpm256 -k WHO=by-tpm256
Get-Content .\grantees.txt | % { "y" | & $exe machine grant $_ -p schemes -e by-tpm256 }
```

- [ ] T3 7x "Access granted" (reading is checked in section 7).

**T4. TPM sealer + sealed seed in the vault**

```powershell
& $exe machine upgrade --sealer tpm --publish-sealed
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
Loop60
```

- [ ] T4a "upgraded: pq SHA256:… (sealer tpm), N wrap(s) rewritten as v2" and "The sealed pq seed is published
  in the vault (pq.sealed_seed) …". AES-256 expected (an AES-128 fallback prints "TPM supports only AES-128 for
  sealing (≈64-bit post-quantum margin)": note it).
- [ ] T4b `machines\<tpm256-id>.json` in the clone has `pq.sealed_seed` with `"sealer": "tpm"`, `"v": 1`;
  `$env:NVOLT_CONFIG\pq\<tpm256-id>.sealed` starts with `NVPQ2` (`Format-Hex … | Select -First 1`).
- [ ] T4c The wintest wrap is now `"scheme": "hybrid-v1"`, `"alg": "p256-ecdh"`. `Loop60` -> 0 / 60.

**T5. Lost-home recovery on the same PC** (the TPM key stays in the `.pq-p256` store)

```powershell
Home .pq-fresh $TPMPIN                    # new, empty
$env:WOLFPKCS11_TOKEN_PATH = "$env:USERPROFILE\.pq-p256\pkcs11"
& $exe machine init --pkcs11 --pkcs11-module embedded --pkcs11-uri "pkcs11:token=wolfPKCS11;id=%01;type=private" --pkcs11-pin-mode env
& $exe join vanlid/nvolt-test-vault
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
Remove-Item Env:WOLFPKCS11_TOKEN_PATH
```

- [ ] T5 Same machine ID as `.pq-p256`; "Recovered the pq seed from the vault (sealer tpm); cached locally"; no
  new file in `machines/`; `run` prints `hello-from-tpm`. (Before 92525b7 this failed with "this machine has no
  PQ key loaded".)
- [ ] T5b Lost cache: `Home .pq-p256 $TPMPIN`, delete
  `$env:NVOLT_CONFIG\pq\<tpm256-id>.sealed`, `& $exe pull -p wintest -e default` -> works, the file is back.

**T6. RSA TPM machine: sealer, publish, granter row**

```powershell
Home .nvolt-c-test $TPMPIN
& $exe machine upgrade --sealer tpm --publish-sealed     # or "already upgraded" + publishes the existing seed
Loop60
& $exe push -p schemes -e by-tpmrsa -k WHO=by-tpmrsa
Get-Content .\grantees.txt | % { "y" | & $exe machine grant $_ -p schemes -e by-tpmrsa }
```

- [ ] T6 upgrade or publish succeeds; `Loop60` 0 / 60 (RSA hybrid); 7x "Access granted".

**T7. TPM key types and refusals**

```powershell
Home .pq-p384 $TPMPIN
& $exe pkcs11 generate --pkcs11-module embedded --token wolfPKCS11 --key-type p384 --pkcs11-pin-mode env
& $exe machine init --pkcs11 --pkcs11-module embedded --pkcs11-uri "pkcs11:token=wolfPKCS11;id=%01;type=private" --pkcs11-pin-mode env
& $exe join vanlid/nvolt-test-vault
Home .pq-p521 $TPMPIN
& $exe pkcs11 generate --pkcs11-module embedded --token wolfPKCS11 --key-type p521 --pkcs11-pin-mode env
```

- [ ] T7a P-384: "Created EC P-384 key (p384-ecdh)"; join works (`<tpm384-id>`). If this TPM lacks P-384 the
  refusal names the reason: note which.
- [ ] T7b P-521: refused "--key-type p521: TPMs (TCG PC Client profile) provide P-256 and P-384, not P-521 (this
  token allows: …)". Nothing created (delete `.pq-p521` afterwards).
- [ ] T7c Optional (`--key-type rsa3072` / `rsa4096` in another fresh home): RSA works up to what the module
  reports; rsa4096 only where the TPM supports it.
- [ ] T7d Optional, with a copy of the Mac's `~/pqtest/keys/ed` as `$env:TEMP\pq-ed`, in `.pq-p384`:
  `& $exe pkcs11 import --pkcs11-module embedded --token wolfPKCS11 --privkey $env:TEMP\pq-ed` -> refused
  "tokens hold RSA/P-256/P-384 for pqvolt; Ed25519 would need X25519 …", no PIN asked, token unchanged.

### 2.H Housekeeping: remove the rc1 phone machines

```powershell
Home .nvolt-c-test $TPMPIN
& $exe machine rm wvanl-pixel-1dc14f18 wvanl-iphone-4672ac1e        # type: yes
```

- [ ] 2.H Removed; every affected env rotated once. If refused because an env (e.g. the live-check project
  `demo`) cannot be rotated by this machine, repeat with `--no-rotate` and note the "Rotation pending" line in
  `& $exe status` (expected for envs this machine cannot rotate).

### 2.Y YubiKey (OpenSC installed; TEST key ECCP256 in retired slot 95 = OpenSC ID "24" = CKA_ID 0x24 = `id=%24` (OpenSC reads the id string as hex; not %18), CN=pqvolt-test-p256; 9D = your real RSA key)

Stop at the first failing command in a block (PowerShell does not stop on a native exit code): after a failed
`machine init --pkcs11`/`join --pkcs11` (which create nothing), a following plain `join`, `pull`, `run`, `push` or
`machine grant` in that home creates a SOFTWARE identity ("First-time Machine Setup"), as upstream does.

**Y1. List**

```powershell
Home .pq-yk $PIVPIN
& $exe pkcs11 list
```

- [ ] Y1a "Module: OpenSC (YubiKey, smart cards)" + the full `opensc-pkcs11.dll` path; Token `<label>` (often
  `PIV_II`); "RSA-2048  id 03 (PIV slot 9d)" and "EC P-256  id 24 (PIV slot 95)", each "usable by pqvolt: yes (…)".
- [ ] Y1b If slot 95 is missing: the KEY_HISTORY hint (OpenSC lists 82-95 only with the PIV Key History
  object; first `ykman piv objects export KEY_HISTORY -`, then the `printf`/PowerShell `WriteAllBytes` and
  `ykman piv objects import KEY_HISTORY key-history.bin` lines). Applying it changes only what OpenSC lists
  (no key is touched): your decision. Any ykman generate hint warns that it replaces the slot and never names
  9d while 9d holds a key.

**Y2. P-256 machine, classical-only v1 join + grant**

```powershell
& $exe machine init --pkcs11 --pkcs11-uri "pkcs11:token=<label>;id=%24;type=private" --pkcs11-pin-mode env
& $exe join vanlid/nvolt-test-vault
Home .nvolt-c-test $TPMPIN; "y" | & $exe machine grant <yk-id> -p wintest -e default
Home .pq-yk $PIVPIN
& $exe pull -p wintest -e default
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
```

- [ ] Y2 `<label>` exactly as listed (spaces as `%20`). Key type p256, no ML-KEM, no local file needed;
  the wintest wrap is `classical-v1` / `p256-ecdh`; pull/run print `hello-from-tpm` (PIV PIN from env, OpenSC
  ECDH on the card).

**Y3. YubiKey granter row (while classical: no FIDO2 touches)**

```powershell
& $exe push -p schemes -e by-yk -k WHO=by-yk
Get-Content .\grantees.txt | % { "y" | & $exe machine grant $_ -p schemes -e by-yk }
```

- [ ] Y3 7x "Access granted".

**Y4. FIDO2 sealer (touch + PIN)**

```powershell
& $exe machine upgrade --sealer fido2
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
& $exe run -p wintest -e default -- cmd /c "echo %GREETING%"
```

- [ ] Y4a upgrade: three Windows Security prompts (touch + FIDO2 PIN: create, derive, verify), never Windows
  Hello as the choice; "(sealer fido2)" and "The sealed pq seed is published in the vault …" (default for fido2).
- [ ] Y4b `machines\<yk-id>.json` has `pq.sealed_seed` `"sealer": "fido2"`; local `pq\<yk-id>.sealed` starts
  with `NVPQ2`. Each `run`: one touch + PIN, `hello-from-tpm` (now hybrid-v1 / p256-ecdh).

**Y5. Fresh home, same YubiKey (portable hardware, no local file)**

```powershell
Home .pq-yk2 $PIVPIN                  # new, empty
& $exe join --pkcs11 --pkcs11-uri "pkcs11:token=<label>;id=%24;type=private" --pkcs11-pin-mode env vanlid/nvolt-test-vault
& $exe pull -p wintest -e default
```

- [ ] Y5a "This key is already registered in the vault as machine <yk-id>; using that identity", one touch +
  PIN, "Recovered the pq seed from the vault (sealer fido2); cached locally"; no second machine in `machines/`.
- [ ] Y5b pull prints `GREETING=hello-from-tpm`. Lost cache: delete `$env:NVOLT_CONFIG\pq\<yk-id>.sealed`,
  pull again -> works (touch + PIN), the file is back.
- [ ] Y5c Since item 29 the same YubiKey also unseals on the Mac (and Linux): see "Item 29" below.

**Y6. Optional: the real 9D RSA key, read-only use** (C_Decrypt only; nothing is written to the card)

```powershell
Home .pq-yk9d $PIVPIN
& $exe machine init --pkcs11 --pkcs11-uri "pkcs11:token=<label>;id=%03;type=private" --pkcs11-pin-mode env
& $exe join vanlid/nvolt-test-vault
Home .nvolt-c-test $TPMPIN; "y" | & $exe machine grant <yk9d-id> -p wintest -e default
Home .pq-yk9d $PIVPIN; & $exe pull -p wintest -e default
```

- [ ] Y6 RSA key enrolled with the OAEP self-test, v1 wrap, `hello-from-tpm`. Skip if you prefer not to enroll
  the real key's public key in the test vault; remove it later with `machine rm <yk9d-id>`.

### 2.S Sealed seed in the vault (item 20G): where it is tested

- PC, YubiKey (fido2 sealer): Y4b (`pq.sealed_seed` with `"sealer": "fido2"`, local blob starts with `NVPQ2`).
- PC, fresh home + same YubiKey: Y5a/Y5b (always the explicit URI of the TEST key, `id=%24`, so the real 9D key is
  never enrolled; the fresh home gets the same machine ID, the case that failed before 92525b7 with "this machine
  has no PQ key loaded").
- Lost cache: Y5b and T5b (delete `pq\<id>.sealed`, `pull` works from the vault copy, the file is back).
- TPM machine (opt-in `--publish-sealed`): T4b, T5 (fresh home on the same PC), T6.
- Software sealer (opt-in): CI (item 27 smoke test on every shipped binary; CLI e2e tests for the published
  seed and `--adopt-identity`); WSL 3c/3d by hand only if you run the optional section 3.
- Refusals: `--publish-sealed` on a Secure Enclave / keychain machine (1.6c, 1.7); a sealed seed copied into
  another machine's file does not unseal (1.9).

**Y9. YubiKey untouched**

- [ ] Y9 `ykman piv info` equals `yk-before.txt` (9D certificate same); `ykman fido credentials list` equals
  `fido-before.txt` (the fido2 sealer's credential is non-discoverable: no `nvolt.local` entry).

---

## 3. WSL (file keys incl. SSH import; no TPM in WSL) — optional since item 27

CI now runs the shipped `pqvolt-linux-amd64` (and every other Linux/Windows/macOS binary) on its own runner
before a release can publish (item 27 B): version, the module-load error path without a TPM, a software round
trip and the hybrid round trip with `machine upgrade --sealer software` in a local vault; SSH-key identities,
the software sealer's published seed and `join --adopt-identity` are covered by the CLI end-to-end tests in the
`test` job. Run this section only if you want to see it by hand (e.g. the hidden passphrase prompt at a real
terminal, 3a). Its row in 7.3 is optional too.

```sh
cd /mnt/c/<folder with tpm2>; sha256sum pqvolt-linux-amd64       # 697f7626…3546
cp pqvolt-linux-amd64 ~/pqvolt && chmod +x ~/pqvolt; P=~/pqvolt
mkdir -p ~/pqtest/proj ~/pqtest/keys && cd ~/pqtest/keys
ssh-keygen -q -t ed25519 -N pq-test-pass -C pqtest -f ed; ssh-keygen -q -t rsa -b 3072 -N '' -C pqtest -f rsa
ssh-keygen -q -t ecdsa -b 384 -N '' -C pqtest -f ec; sha256sum * > ../keys.sha256; cd ~/pqtest/proj
NVOLT_CONFIG=~/pqtest/home-ed  $P machine init --name wsl-ed  --privkey ~/pqtest/keys/ed    # passphrase prompt
NVOLT_CONFIG=~/pqtest/home-ed  $P init && NVOLT_CONFIG=~/pqtest/home-ed $P push -k WSL_FOO=bar
NVOLT_CONFIG=~/pqtest/home-rsa $P machine init --name wsl-rsa --privkey ~/pqtest/keys/rsa && NVOLT_CONFIG=~/pqtest/home-rsa $P init
NVOLT_CONFIG=~/pqtest/home-ec  $P machine init --name wsl-ec  --privkey ~/pqtest/keys/ec  && NVOLT_CONFIG=~/pqtest/home-ec  $P init
for h in rsa ec; do echo y | NVOLT_CONFIG=~/pqtest/home-ed $P machine grant $(jq -r .id ~/pqtest/home-$h/machines/machine-info.json); done
for h in ed rsa ec; do NVOLT_CONFIG=~/pqtest/home-$h $P run -c 'echo got:$WSL_FOO'; done
```

- [ ] 3a Init texts as in 1.2a (x25519 from ssh-ed25519, rsa, p384); the ed key asks its passphrase (hidden).
- [ ] 3b `got:bar` three times; wraps (`.nvolt/.nvolt/wrapped_keys/default/*.json`, jq as in 1.5c): ed/ec
  `classical-v1` x25519/p384-ecdh, rsa `v1`.

```sh
NVOLT_CONFIG=~/pqtest/home-ec $P machine upgrade --sealer software --publish-sealed
rm -rf ~/pqtest/home-ec2; NVOLT_CONFIG=~/pqtest/home-ec2 $P machine init --name wsl-ec --privkey ~/pqtest/keys/ec
NVOLT_CONFIG=~/pqtest/home-ec2 $P join </dev/null
NVOLT_CONFIG=~/pqtest/home-ec2 $P join --adopt-identity </dev/null
NVOLT_CONFIG=~/pqtest/home-ec2 $P run -c 'echo got:$WSL_FOO'
sha256sum -c ../keys.sha256
```

- [ ] 3c upgrade: "(sealer software), 1 wrap(s) rewritten as v2", "The sealed pq seed is published in the vault".
- [ ] 3d `join` without a terminal: "the vault in ./.nvolt lists this machine's key as machine <id>; to take
  over that identity re-run with --adopt-identity (only for a vault you trust; nothing changed)". With
  `--adopt-identity`: "This key is already registered in the vault as machine <id>; using that identity" and
  "Recovered the pq seed from the vault (sealer software); cached locally"; `got:bar`.
  (At a terminal it asks "Take over that identity? [y/N]" instead.)
- [ ] 3e Key files unchanged (all OK).
- [ ] 3f Optional: an `sk-ssh-ed25519`/`sk-ecdsa` key (if you have one) is refused as sign-only, pointing to
  `machine upgrade --sealer fido2`, before any passphrase prompt.

---

## 4. Hyper-V Linux VM (Ubuntu 24.04, vTPM `/dev/tpmrm0`)

```sh
ls -l /dev/tpmrm0                                   # crw-rw---- root tss
id -nG | grep -w tss || { sudo usermod -aG tss $USER; newgrp tss; }    # never run pqvolt as root
sha256sum pqvolt-linux-amd64-tpm-static             # 9b128923…02dd
chmod +x pqvolt-linux-amd64-tpm-static; P=$PWD/pqvolt-linux-amd64-tpm-static; file $P   # statically linked
export NVOLT_CONFIG=~/.pq-vm NVOLT_PKCS11_PIN=<new test PIN>
$P pkcs11 list
$P pkcs11 generate --token wolfPKCS11 --pkcs11-pin-mode env
$P machine init --pkcs11 --pkcs11-uri 'pkcs11:token=wolfPKCS11;id=%01;type=private' --pkcs11-pin-mode env
$P join vanlid/nvolt-test-vault
```

- [ ] 4a list: "Module: built-in TPM (wolfPKCS11)", "Path: builtin (linked into this pqvolt binary; no
  --pkcs11-module needed)", a "TPM:" line, hint `pqvolt pkcs11 generate --token wolfPKCS11`.
- [ ] 4b generate: EC P-256 (default). join: note `<vm-id>`.

Grant from the PC (`Home .nvolt-c-test $TPMPIN; "y" | & $exe machine grant <vm-id> -p wintest -e default`), then on the VM:

```sh
$P pull -p wintest -e default                       # GREETING=hello-from-tpm
fail=0; for r in 1 2 3; do for i in $(seq 20); do
  out=$($P run -p wintest -e default -c 'echo $GREETING' 2>&1)
  if [ $? -ne 0 ] || ! grep -q hello-from-tpm <<<"$out"; then fail=$((fail+1)); echo "$out" | tail -3; fi
done; echo "round $r failures so far: $fail"; done; echo "TOTAL FAILURES: $fail / 60"
$P machine upgrade --sealer tpm --publish-sealed     # then the loop again
```

- [ ] 4c Loop 0 / 60 classical (rc1 failed 2-20/20 per run here); upgrade "(sealer tpm)"; loop 0 / 60 hybrid.
- [ ] 4d VM granter row (copy `grantees.txt` from the Mac): `$P push -p schemes -e by-vm -k WHO=by-vm`, then
  `for id in $(cat grantees.txt); do echo y | $P machine grant $id -p schemes -e by-vm; done` -> 7x granted.
- [ ] 4e RSA: `export NVOLT_CONFIG=~/.pq-vm-rsa`, `$P pkcs11 generate --token wolfPKCS11 --key-type rsa2048 --pkcs11-pin-mode env`,
  machine init/join as above, grant from the PC, pull, loop -> 0 / 60.
- [ ] 4f Embedded-module binary: `pqvolt-linux-amd64` (sha e808c9d6…) in `~/.pq-vm-emb`, with
  `--pkcs11-module embedded` in generate and machine init; one loop -> 0 / 60.

---

## 5. Pixel (pqvolt Android app)

Details and screenshots of each screen: `checklist-d.md`. Mac terminal from section 1 (`pq` function).

**5.1 Install**

- [ ] 5.1a Uninstall the old **nvolt** app (long-press > App info > Uninstall, or `adb uninstall dev.vanlid.nvolt`).
  (The rc1 machine `wvanl-pixel-1dc14f18` was removed in 2.H.)
- [ ] 5.1b Optional before installing: StrongBox hardware test (checklist-d §3, `connectedDebugAndroidTest …HwTest`):
  2 tests pass, 2 fingerprint prompts.
- [ ] 5.1c Install `~/dev/work/out/rc2/pqvolt-android.apk`: `adb install -r ~/dev/work/out/rc2/pqvolt-android.apk`
  (pairing: checklist-d §2) -> `Success`; or copy the APK to the phone and open it in Files ("Install unknown
  apps" once, Play Protect "Install anyway"). Optional cert check:
  `$ANDROID_HOME/build-tools/36.0.0/apksigner verify --print-certs ~/dev/work/out/rc2/pqvolt-android.apk | grep SHA-256`
  -> `c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a`.
- [ ] 5.1d Launcher shows **pqvolt** with the new icon (shield, lattice, bolt with a dark outline; crisp at
  home-screen size). Themed icon: no outline (known).

**5.2 Token + repo by QR**

```sh
pq m-ed push -p phonetest -e default -k GREETING=hello-from-mac       # project for the phones
pq m-ed mobile link --repo vanlid/nvolt-test-vault
nvolt run -p pqvolt-test -- pqvolt mobile link --repo vanlid/nvolt-test-vault --with-token   # run from a folder without ./.nvolt, on your normal machine (not a pq home): the phone-test token is in vanlid/secrets, project pqvolt-test, key NVOLT_GITHUB_TOKEN (test vault only, Contents R/W); no pasting. Regenerate it after rc2 testing.
```

- [ ] 5.2a Repo-only QR: printed link `nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fnvolt-test-vault`.
  App: repo list > **Scan QR** > rationale > **Allow camera** > scan -> "Add this repo?" with the URL, no token
  line. **Cancel** adds nothing; scan again > **Add** -> repo `vanlid_nvolt-test-vault` "org vault".
- [ ] 5.2b `--with-token` (token injected by `nvolt run -p pqvolt-test`, so no hidden prompt; without the injection it prompts): a WARNING that the QR contains a secret, the printed link has no token.
  App: Settings > **Scan QR** -> "A GitHub token (hidden) will be stored on this phone … replacing the current
  token" > **Add** -> "token saved", "A token is stored." Run `clear` in the terminal.
- [ ] 5.2c A non-pqvolt QR (any website) -> "Not a pqvolt link: …" (no token text), nothing changes.
- [ ] 5.2d GitHub only (rc2 decision): type `https://gitlab.com/vanlid/nvolt-test-vault` into **GitHub repo URL** >
  **Add repo** -> exactly "Only github.com repositories can be added in this release (other git hosts come later). Use https://github.com/<owner>/<repo>." Nothing is added. Then
  `https://github.com/vanlid/nvolt-test-vault` still adds (or reports the existing `vanlid_nvolt-test-vault`).

**5.3 Join with the name field**

- [ ] 5.3a Repo > "Not joined" > **Join this phone**: **Machine name** prefilled `m-pixel-10` (device name; a shared
  prefix is suggested only when all IDs in the repo share one, which the test vault's do not). "Machine ID:
  <name>-<7 chars>" updates live.
- [ ] 5.3b Type `a/b`: red "invalid machine name …", Join disabled; empty: "enter a machine name", Join disabled.
- [ ] 5.3c **Join** > fingerprint -> "Joined. Ask another machine to grant <pixel-id>:" + the grant command;
  `machines/<pixel-id>.json` on GitHub has `"hostname"` = the device name.

**5.4 Grant, sync summary, reveal, lock, push**

```sh
echo y | pq m-ed machine grant <pixel-id> -p phonetest -e default
pq m-ed push -p schemes -e by-pixel -k WHO=by-pixel && echo y | pq m-ed machine grant <pixel-id> -p schemes -e by-pixel
```

- [ ] 5.4a Repo screen **Sync** -> "Updated: N new change(s) (latest: <subject>)"; Sync again -> "Already up to
  date". Never a bare "Up to date".
- [ ] 5.4b phonetest > default: **Locked**. GREETING > **Reveal** > fingerprint -> `hello-from-mac`. After **Lock**
  the next Reveal shows the fingerprint prompt again. (Lock button/state, reveal text and the Copy flow are
  covered by the CI emulator tests, item 27 G.)
- [ ] 5.4b2 **Copy**, switch to another app within a few seconds and paste: the value pastes. Wait over a minute
  (pqvolt in the background), paste: still the secret (pqvolt cannot read the clipboard from the background).
  Open pqvolt again, then paste elsewhere: empty (cleared on return). Copy again, then copy some other text in
  another app within 60 s: after a minute and a return to pqvolt that other text is still there (item 27 G).
- [ ] 5.4c New value `hello-from-pixel` > **Save** -> "Saved GREETING locally, not pushed yet" + **Push now** >
  tap -> "Pushed". Mac: `pq m-ed pull -p phonetest -e default` -> `GREETING=hello-from-pixel`.
- [ ] 5.4d After a Save without push, Sync shows " · 1 local change(s) not pushed".
- [ ] 5.4e Sync/Push below the repo screen: environments, keys, secret and Access screens show **Sync** at the top
  right (no fingerprint; same "Updated: …" / "Already up to date" message there, the list refreshes). **Push** shows
  next to it only after a local change (Save/Delete/Grant/Re-wrap, or a Sync reporting local changes) with "Local
  changes not pushed" / "N local change(s) not pushed" under the title; Push -> "Pushed", then it disappears. Both
  greyed while busy; the labels never wrap.

**5.5 Grant screen (Pixel granter row, env `schemes/by-pixel`)**

- [ ] 5.5a schemes > by-pixel > **Grant access**: the 7 `mac-*` grantees first, "no access · tap to grant", each
  row "<hostname> · <key type> · <classical alg> · no access · will get a classical-v1 wrap · tap to grant" (rsa,
  p256, p384, p521, x25519). Granted rows greyed "<hostname> · <key type> · has access (v1, rsa-oaep-sha256)" /
  "has access (hybrid v2, p256-ecdh)" / "has access (classical-v1, x25519)". This phone is not listed.
- [ ] 5.5b Tap each of the 7 > fingerprint once (if locked) > "… locally, not pushed yet" + **Push now** > Push.
  Rows move to "has access (v1, rsa-oaep-sha256)" (rsa*) / "has access (classical-v1, <alg>)" (EC: p256-ecdh etc., x25519).
- [ ] 5.5c A v1/classical row of a machine that has ML-KEM shows **Re-wrap as v2** (after section 7.H you will
  see it on these rows; optional there).

**5.6 Revoke**

```sh
echo y | pq m-ed machine grant $(jq -r .id ~/.pq/m-spare/machines/machine-info.json) -p phonetest -e default
```

- [ ] 5.6a Access screen (phonetest/default): one button, **Revoke selected** (no "Revoke without rotating" next to
  it, nothing wraps). Tick `mac-spare` > **Revoke selected** > dialog **Revoke access?** with the machine list and
  **Rotate the key (recommended)** switched ON (rotation text) > **Revoke** -> "Revoked <id> from default and rotated
  its key; pushed". Mac pull still works.
- [ ] 5.6b Grant `mac-spare` again (Mac), Sync, tick it > **Revoke selected** > switch **Rotate the key
  (recommended)** OFF -> the red warning (old key still known until you rotate) replaces the rotation text > **Revoke**
  -> "… without rotating (rotation pending); pushed"; red "Rotation pending: <id>" banner on Access and keys
  screens (also after reopening). `pq m-ed status` shows the same entry.
- [ ] 5.6c `pq m-ed rotate -p phonetest -e default`, then Sync on the phone -> banner gone.
- [ ] 5.6d Revoking every other holder -> the core's "would leave no machine with access"-type error, nothing pushed.

**5.7 About, security**

- [ ] 5.7a Settings > About: exactly "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.", "Version 1.0.25.2 (1002503)", the github.com/vanlid/nvolt-pkcs11 link,
  **License** (MIT with Commons Clause, both copyright lines).
- [ ] 5.7b Screenshot in the app -> blocked / black (FLAG_SECURE); blank in Recents. (Home and back -> value
  gone, **Locked**: covered by the CI emulator tests, item 27 G.)
- [ ] 5.7c Fingerprint **Cancel** -> "Fingerprint: cancelled. Nothing was unlocked."

---

## 6. iPad / iPhone (pqvolt iOS app)

Details: `checklist-e.md`. Same Mac terminal.

**6.1 Install**

- [ ] 6.1a Delete the old **Nvolt** app (long-press > Remove App > Delete App; also deletes its Keychain items).
  (`wvanl-iphone-4672ac1e`, the iPad's rc1 machine, was removed in 2.H.)
- [ ] 6.1b Sideloadly: drag `~/dev/work/out/rc2/pqvolt-ios.ipa`, pick the iPad, your Apple ID, keep bundle ID
  `dev.vanlid.pqvolt`, **Start** -> "Done". Trust the developer (Settings > General > VPN & Device Management).
- [ ] 6.1c Home Screen: **pqvolt**, new icon. The app fills the screen (native iPad, no 2x/iPhone window), rotates
  to all four orientations, lists are a centered column on a full-screen iPad, Split View/Slide Over use the
  narrow layout. Texts say "this iPad".

**6.2 Token, repo by QR, join**

- [ ] 6.2a Settings > token (or `mobile link --with-token` QR as in 5.2b) -> "A token is stored on this iPad."
- [ ] 6.2b (SKIPPED for rc2, user ruling 2026-12-06: camera scan proven with the token QR on 2026-12-06, no-token sheet covered by the UI tests) **Scan QR** (portrait and landscape: preview upright both ways) on `pq m-ed mobile link --repo
  vanlid/nvolt-test-vault` -> sheet "Add from QR code" with the URL and "No token in this code: the token stored
  on this iPad is kept." **Cancel** adds nothing; **Add repo** -> "Added vanlid_nvolt-test-vault". A website QR
  -> "This is not a pqvolt QR code …".
- [ ] 6.2b2 GitHub only (rc2 decision): type `https://gitlab.com/vanlid/nvolt-test-vault` in the
  `https://github.com/owner/repo` field > **Add repo** -> exactly "Only github.com repositories can be added in this release (other git hosts come later). Use https://github.com/<owner>/<repo>."
  Nothing is added. `https://github.com/vanlid/nvolt-test-vault` still adds (or is already there).
- [ ] 6.2c **Join this iPad**: name prefilled `m-ipad`; `/` or empty -> red error, Join disabled. **Join** (no
  Face ID prompt) -> machine ID `m-ipad-XXXXXXX`; `machines/<ipad-id>.json` has `"hostname": "ipad"`.

**6.3 Face ID, add, push, sync summary**

```sh
echo y | pq m-ed machine grant <ipad-id> -p phonetest -e default
pq m-ed push -p schemes -e by-ipad -k WHO=by-ipad && echo y | pq m-ed machine grant <ipad-id> -p schemes -e by-ipad
```

- [ ] 6.3a Repo > Sync -> "Updated: N new change(s) (latest: …)", again -> "Already up to date".
- [ ] 6.3b phonetest > default > GREETING > **Reveal**: one Face ID/Touch ID (first time the iOS permission text
  "Face ID unlocks your pqvolt vault keys."), value shown, row **Unlocked**, hidden after 30 s.
- [ ] 6.3c Visible **Add secret** button below the keys (the toolbar + does the same). Save a new GREETING > **Push
  now** -> "Pushed"; Mac `pq m-ed pull -p phonetest -e default` shows it.
- [ ] 6.3c2 Sync/Push below the repo screen: environments, keys, secret and Grant screens have a Sync icon
  (arrows) in the navigation bar (no Face ID; same message in the banner). A Push icon (arrow up) appears next to it
  only after a local change (on iPadOS/iOS 26 with "Local changes not pushed" under the title); tap -> "Pushed",
  the icon goes away. Both disabled while busy.
- [ ] 6.3d App switcher shows only the lock cover. (Back from Home -> value gone, **Locked**: covered by the
  simulator UI tests, item 27 G.)
- [ ] 6.3e Unlock phonetest/default, then open schemes/by-ipad and Reveal (Face ID prompt): back on
  phonetest/default it shows **Locked** again (by design: the prompt makes the app inactive, which locks the
  other environments; the decision is unit-tested, item 27 G, the real prompt only here).

**6.4 Grant screen (iPad granter row, env `schemes/by-ipad`)**

- [ ] 6.4a schemes > by-ipad > **Grant another machine…**: sections "Can be granted" (the 7 `mac-*`, grey line
  "<host> · <key type> · <classical scheme>", e.g. "… · x25519 · x25519", "… · p521 · p521-ecdh"), "Cannot be
  granted" (reason shown), "Already have access" ("has access (v1, rsa-oaep-sha256)", "has access (classical-v1,
  x25519)", "has access (hybrid v2, p256-ecdh)").
- [ ] 6.4b Tap each of the 7 (as on Android, user ruling 2026-12-06): the first tap asks Face ID once, every tap
  -> "Granted <id> on schemes/by-ipad locally. Push to publish it." with **Push now**; each moves to "Already have
  access" with v1 (rsa) / classical-v1 (EC, x25519). Then one **Push now** -> "Pushed" (one commit for all 7).

**6.5 Revoke** — SKIPPED for rc2 (user ruling 2026-12-06): revoke/rotate is shared Go code (unit tests, CLI, Pixel) and the iOS revoke sheet is covered by the simulator UI tests (item 27 G).

- [ ] 6.5a Grant `mac-spare` on phonetest/default from the Mac; Sync. "Already have access" > circle next to
  `mac-spare` > **Revoke selected** (the only revoke button) > sheet **Revoke access?** > switch **Rotate the key
  (recommended)** OFF -> red "still know the old key until you rotate" text > **Revoke** -> "Revoked … without
  rotating (rotation pending) and pushed", orange "Rotation pending: <id>" on Grant and key list, also after Sync; `pq m-ed status` too.
- [ ] 6.5b Re-grant from the Mac, Sync, select > **Revoke selected** > sheet, switch ON (default, "rotated" text) >
  **Revoke** ->
  "Revoked …, rotated its key and pushed", banner gone, Reveal still works, Mac pull works.

**6.6 About; no-biometry refusal**

- [ ] 6.6a Settings, section **About** at the bottom (not a separate screen): exactly "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.", link github.com/vanlid/nvolt-pkcs11 (issues go here), **License** (both
  copyright lines), Version `1.0.25.2 (1002503)`.
- [ ] 6.6b Mac-installed copy (Sideloadly onto the Apple Silicon Mac, which has no Touch ID): add the repo, Join ->
  "Not joined: this device has no Face ID/Touch ID; it can never unlock this vault's keys (<reason>). Nothing was
  created or pushed." No new `machines/*.json` on GitHub.
- [ ] 6.6c Optional, iPhone: the same 6.1-6.3 on the iPhone (device word `iphone`, portrait only).

---

## 7. Grants across all schemes

### 7.1 Which machine can hold which key

| Machine type | Key types it can hold (pqvolt) | How |
|---|---|---|
| File key (Mac, WSL, Linux, Windows) | RSA 2048-4096 (up to 8192), P-256, P-384, P-521, X25519 | `machine init` (RSA PEM / SE) or `--privkey <SSH key>`: ssh-ed25519 -> X25519 |
| TPM (wolfPKCS11 2.2: PC fTPM, VM vTPM) | RSA (2048/3072; 4096 if the module reports it), P-256 (default for new keys), P-384 | `pkcs11 generate --key-type …` on an empty token |
| YubiKey / OpenSC PIV | RSA, P-256, P-384 (not P-521, not Ed25519/X25519) | keys made with ykman; pqvolt never generates/imports on PIV |
| Secure Enclave (Mac, iPhone/iPad) | P-256 only | `machine init --key-type p256 --secure-enclave`, app Join |
| Android (StrongBox) | P-256 only | app Join |
| Other PKCS#11 tokens (SoftHSM, HSMs) | RSA, P-256, P-384, P-521 as the module allows | |

Every machine can **wrap to** (grant) every scheme, phones included: the grantee's key type decides the scheme.
ML-KEM is never forced by the key type; only the vault policy decides.

### 7.2 Expected wrap per grantee (any granter with access, rc2)

| Grantee key | v1 policy, grantee without ML-KEM | grantee with ML-KEM (any policy) | hybrid policy, grantee without ML-KEM |
|---|---|---|---|
| rsa2048 / rsa3072 / rsa4096 | v1 (upstream format) | `hybrid-v1` / `rsa-oaep-sha256` | refused: "machine <id> needs `nvolt machine upgrade` (vault policy: hybrid)" |
| p256 | `classical-v1` / `p256-ecdh` | `hybrid-v1` / `p256-ecdh` | refused (same) |
| p384 | `classical-v1` / `p384-ecdh` | `hybrid-v1` / `p384-ecdh` | refused (same) |
| p521 | `classical-v1` / `p521-ecdh` | `hybrid-v1` / `p521-ecdh` | refused (same) |
| x25519 | `classical-v1` / `x25519` | `hybrid-v1` / `x25519` | refused (same) |

Old builds (section 8): rc1 refuses p384/p521/x25519 grantees ("unknown key_type" or "needs `nvolt machine
upgrade` (pNNN key without a pq block)") and pq-less p256; it can still wrap RSA and p256+ML-KEM.

### 7.3 Granter x grantee matrix (classical phase: envs `schemes/by-*`, grantees still without ML-KEM)

Granter rows were done in their sections. Check every cell with the loop below (Mac terminal):

```sh
for e in by-mac by-se by-tpm256 by-tpmrsa by-yk by-vm by-pixel by-ipad; do
  for n in ed rsa2k rsa3k rsa4k p256 p384 p521; do
    printf '%-9s %-6s ' $e $n; pq m-$n pull -p schemes -e $e 2>&1 | grep -E '^WHO=|Error' | head -1; done; done
C=~/.pq/m-ed/orgs/vanlid/nvolt-test-vault/schemes/wrapped_keys
for e in $C/*; do for f in $e/*.json; do echo "$(basename $e) $(basename $f .json) $(jq -r '[(.version//1),(.scheme//"v1"),(.classical.alg//"-")]|@tsv' $f)"; done; done
```

| Granter (env) | rsa2048 | rsa3072 | rsa4096 | p256 | p384 | p521 | x25519 |
|---|---|---|---|---|---|---|---|
| Mac file key x25519 (`by-mac`, 1.5) | [ ] v1 | [ ] v1 | [ ] v1 | [ ] cl | [ ] cl | [ ] cl | [ ] cl |
| Mac Secure Enclave (`by-se`, 1.6d) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| PC TPM P-256 (`by-tpm256`, T3) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| PC TPM RSA (`by-tpmrsa`, T6) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| PC YubiKey P-256 (`by-yk`, Y3) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| VM vTPM P-256 (`by-vm`, 4d) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| Pixel StrongBox P-256 (`by-pixel`, 5.5) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| iPad SE P-256 (`by-ipad`, 6.4) | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] |
| WSL file keys (local vault, section 3, optional) | - | [ ] v1 | - | - | [ ] cl | - | [ ] cl |

Expected in every cell: the pull prints `WHO=<env>`; the wrap is `1 v1 -` for RSA and `2 classical-v1 <alg>`
("cl") for the others, whoever the granter is. Granter hardware holders themselves (TPM P-384 from T7, the YubiKey,
the VM, the phones) were granted and read in their own sections.

### 7.H Hybrid phase (grantees get ML-KEM)

```sh
for n in ed rsa2k rsa3k rsa4k p256 p384 p521; do pq m-$n machine upgrade --sealer software; done
# then re-run both loops of 7.3
pq m-ed push -p schemes -e by-mac-h -k WHO=by-mac-h
for id in $(tail -n +2 ~/pqtest/grantees.txt); do echo y | pq m-ed machine grant $id -p schemes -e by-mac-h; done
for n in rsa2k rsa3k rsa4k p256 p384 p521; do pq m-$n pull -p schemes -e by-mac-h; done
```

- [ ] 7.Ha Each upgrade: "upgraded: pq SHA256:… (sealer software), N wrap(s) rewritten as v2" (its own wraps in
  every by-* env).
- [ ] 7.Hb The 7.3 loops: every pull still `WHO=…`; every wrap now `2 hybrid-v1 <alg>` (rsa-oaep-sha256 for RSA).
- [ ] 7.Hc `by-mac-h`: all new grants are `hybrid-v1`; pulls OK.
- [ ] 7.Hd Optional, phones: a fresh env granted from the Pixel/iPad to the upgraded grantees gives `hybrid-v1`
  (the grant screens show "… + ML-KEM"); on the iPad the older v1/classical wraps of upgraded machines no longer
  appear (rewritten); a machine still on v1 with ML-KEM shows **Re-wrap as v2**.

---

## 8. Policy hybrid refusals and old-build fail-closed check

### 8.1 Old build (rc1) fails closed (policy still v1)

```sh
mkdir -p ~/pqtest/rc1 && cd ~/pqtest/rc1
gh release download v1.0.25.2-rc1 -R vanlid/nvolt-pkcs11 -p nvolt-darwin-arm64 -p SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing && chmod +x nvolt-darwin-arm64; O=~/pqtest/rc1/nvolt-darwin-arm64
cd ~/pqtest/keys
NVOLT_CONFIG=~/.pq/rc1 $O machine init --name mac-rc1 && NVOLT_CONFIG=~/.pq/rc1 $O join vanlid/nvolt-test-vault
RC1=$(jq -r .id ~/.pq/rc1/machines/machine-info.json)
echo y | pq m-ed machine grant $RC1 -p schemes -e by-mac
NVOLT_CONFIG=~/.pq/rc1 $O pull -p schemes -e by-mac                       # reading works
G=~/.pq/rc1/orgs/vanlid/nvolt-test-vault; H=$(git -C $G rev-parse HEAD)
NVOLT_CONFIG=~/.pq/rc1 $O push -p schemes -e by-mac -k FROM_RC1=1
echo y | NVOLT_CONFIG=~/.pq/rc1 $O sync -e by-mac
NVOLT_CONFIG=~/.pq/rc1 $O machine grant $(jq -r .id ~/.pq/m-spare/machines/machine-info.json) -p schemes -e by-mac <<<y
git -C $G status --short; [ "$(git -C $G rev-parse HEAD)" = "$H" ] && echo HEAD-UNCHANGED
git -C $G fetch -q && git -C $G status -sb | head -1        # no "ahead"/"behind" from rc1
```

- [ ] 8.1a rc1 `pull` prints `WHO=by-mac` (rc1 reads its own v1 wrap).
- [ ] 8.1b `push` and `sync`: an error naming one of the new-scheme machines (seen on the Mac with a local vault:
  "machine <id> previously had a v2 wrap but its pq block is missing …", or "unknown key_type" / "unsupported
  scheme "classical-v1""), and **nothing written**: `git status --short` empty, HEAD unchanged, no new commit on
  GitHub. Run `sync` with `-e by-mac` only (`sync` has no `-p`; it works on the auto-detected project); if it
  says it cannot find the project, note it and rely on push.
- [ ] 8.1c rc1 `machine grant` of an x25519/p384/p521 machine: refused, e.g. "cannot grant access: machine <id>
  needs `nvolt machine upgrade` (p384 key without a pq block)". (`mac-spare` is x25519.)
- [ ] 8.1d Known caveat (no check needed): an old build can still `machine grant` an **RSA** machine that has no
  wrap yet (v1 wrap); `pqvolt status` reports such wraps.
- [ ] 8.1e Remove the rc1 machine: `pq m-ed machine rm $RC1` (yes).

### 8.2 Policy hybrid

```sh
pq m-ed vault policy --min-scheme hybrid
```

- [ ] 8.2a Refused while machines with access have no pq key, listing them ("cannot set min_scheme hybrid: N
  machine(s) with access have no pq key; run `pqvolt machine upgrade` on each (or remove their access):" + list.
  Expected at this point: `mac-edpp`, `mac-rsapp`, `mac-ecpp` (by-mac), the VM RSA machine (wintest) and, if
  done, the 9D machine; not the Secure Enclave, keychain, upgraded TPM/YubiKey/VM P-256 machines or the phones.
- [ ] 8.2b Upgrade or `machine rm` each listed machine (file keys: `machine upgrade --sealer software`; token
  machines: `--sealer tpm` / `fido2`), then the command succeeds: "✓ Vault policy set to min_scheme hybrid".
- [ ] 8.2c New pq-less machine: `ssh-keygen -q -t ecdsa -N '' -C pqtest -f ~/pqtest/keys/late`,
  `pq m-late machine init --name mac-late --privkey ~/pqtest/keys/late && pq m-late join vanlid/nvolt-test-vault`;
  `echo y | pq m-ed machine grant <late-id> -p schemes -e by-mac` -> "cannot grant access: machine <late-id> needs
  `nvolt machine upgrade` (vault policy: hybrid)"; `pq m-late push -p schemes -e by-mac -k X=1` -> refused
  ("no access …" / policy), nothing written.
- [ ] 8.2d Apps: Pixel and iPad grant screens show `mac-late` as not grantable with that reason (iPad section
  "Cannot be granted").
- [ ] 8.2e Set back if you want: `pq m-ed vault policy --min-scheme v1` (or leave hybrid; note which).

---

## 9. Signer service dry run (optional; only after you set it up per `deploy/signer/README.md`)

Nothing here touches a vault. The signer is ntfy-triggered (no polling): `release.yml` posts `release <tag> ready` to a separate trigger topic, the container also checks at start and once a day; topics and the user steps are in `deploy/signer/README.md`.

- [ ] 9.1 Before rc2: `cd deploy/signer && docker compose run --rm signer signer.sh --once` -> one pass, log lines
  on stdout, nothing to sign (rc1 has no `pqvolt-android-unsigned.apk`), no ntfy message.
- [ ] 9.2 After rc2 is cut (release has `pqvolt-android-unsigned.apk` and its attestation): within 5 minutes the
  phone gets "pqvolt v1.0.25.2-rc2 signed (prerelease)" + sha256; the release gains `pqvolt-android.apk`; only that
  line of `SHA256SUMS` was added.
- [ ] 9.3 Verify the result (Mac):
  ```sh
  mkdir -p ~/pqtest/rel && cd ~/pqtest/rel
  gh release download v1.0.25.2-rc2 -R vanlid/nvolt-pkcs11 -p 'pqvolt-android*.apk' -p pqvolt-ios.ipa -p SHA256SUMS
  shasum -a 256 -c SHA256SUMS --ignore-missing
  gh attestation verify pqvolt-android-unsigned.apk --repo vanlid/nvolt-pkcs11 --signer-workflow vanlid/nvolt-pkcs11/.github/workflows/release.yml --source-ref refs/tags/v1.0.25.2-rc2
  $ANDROID_HOME/build-tools/36.0.0/apksigner verify --print-certs pqvolt-android.apk | grep SHA-256
  ```
  -> all OK; attestation verified; cert `c5b2c963c131ca64970578faa16302b930cd10a95d91ce0910fb88aa2b9ff65a`.
- [ ] 9.4 Idempotent: `docker compose run --rm signer signer.sh --once` again -> nothing to do, no new upload.
- [ ] 9.5 CLI assets too: `gh release download v1.0.25.2-rc2 -R vanlid/nvolt-pkcs11 -p pqvolt-windows-amd64.exe -p nvolt-windows-amd64.exe`,
  `gh attestation verify pqvolt-windows-amd64.exe -R vanlid/nvolt-pkcs11` OK; both files have the same sha256.

---

## Item 25 (fail-closed follow-ups)

Needs a build that contains item 25 (feat/hybrid-mobile after the item 25 merge: the dev release from the
dev-channel run, or `go build -o ~/pqtest/i25/pqvolt ./cmd/pqvolt` from the merged checkout). The
rebuilt dev.426 test builds (6898064) have it. Mac, local vaults only (no GitHub, no real `~/.nvolt`):

```sh
P25=~/pqtest/i25/pqvolt            # the item-25 build
q() { local h=$1; shift; NVOLT_CONFIG=~/.pq/i25-$h "$P25" "$@"; }
rm -rf ~/pqtest/i25/v ~/.pq/i25-*; mkdir -p ~/pqtest/i25/v && cd ~/pqtest/i25/v
q a machine init --name i25a && q a init && q a push -e default -k A=1
M=$(dirname "$(find .nvolt -type d -name machines)")   # policy.json lives next to machines/
```

### I25.B v1 wrap refused under policy hybrid

```sh
echo '{"min_scheme":"hybrid"}' > "$M/policy.json"     # by hand: `vault policy` refuses while a1 has no pq key
q a run -e default -c 'echo A=$A'; echo "exit=$?"
q a status | grep -i 'policy\|remain'
q a machine upgrade --sealer software
q a run -e default -c 'echo A=$A'
rm "$M/policy.json"
```

- [ ] I25.B1 `run` fails (exit 1): "wrap is not hybrid: machine i25a-… holds a v1 wrap in environment default, but
  the vault policy requires hybrid; refused (fix: run `pqvolt machine upgrade` on machine i25a-… …)". `A=1` is NOT printed.
- [ ] I25.B2 `status`: "Policy: min_scheme hybrid" and "⚠ 1 v1 wraps remain (policy hybrid)".
- [ ] I25.B3 `machine upgrade`: "… 1 wrap(s) rewritten as v2"; then `run` prints `A=1`.

### I25.D last holder of an environment needs --force

```sh
q b machine init --name i25b && q b join
echo n | q b push -e solo -k S=1              # "n": do not grant i25a, so i25b alone holds solo
B=$(jq -r .id ~/.pq/i25-b/machines/machine-info.json)
echo yes | q a machine rm $B; echo "exit=$?"
echo yes | q a machine rm --force $B; echo "exit=$?"
ls "$M/wrapped_keys/solo/" "$M/machines/"
```

- [ ] I25.D1 Without `--force`: exit 1, "refusing: removing i25b-… would leave no machine holding the key of solo
  (its secrets would become unreadable); grant another machine first, or pass --force to retire it (nothing changed)".
- [ ] I25.D2 With `--force`: "WARNING: --force: NO machine will be able to open solo any more (its secrets stay,
  unreadable for everyone)", then "✓ Removed i25b-…"; `wrapped_keys/solo/` is empty and `machines/` lists only
  i25a (+ the marker).

### I25.F declined confirmation, status, verify

```sh
q c machine init --name i25c && q c join
C=$(jq -r .id ~/.pq/i25-c/machines/machine-info.json)
echo n | q a machine grant $C -e default; echo "exit=$?"
q a vault verify | tail -3
```

- [ ] I25.F1 Declined grant: "Aborted", then "Error: aborted at the confirmation prompt: access not granted", exit 1
  (was exit 0). Same for `machine rm` answered with anything but `yes` ("… nothing removed").
- [ ] I25.F2 `vault verify` ends with "Vault is functional but has warnings" or "healthy" (no structure error).
- [ ] I25.F3 Org vault (test vault, any home from section 1, from `~/pqtest/keys`): `pq m-ed vault verify` lists
  "Can access 'schemes/by-mac'" etc. per project and "Vault structure is valid" (before item 25 it reported
  "required directory missing: …/secrets" and checked no environment).
- [ ] I25.F4 In section 8.2 (policy hybrid), `pqvolt status` shows a classical-v1 grant as `classical` (not `v2`)
  and, if any are left, "⚠ N classical-v1 wraps remain (policy hybrid)". Machines listed by a "remain" line can
  no longer read those environments (I25.B); run `machine upgrade` on them or rewrap from another machine.

- [ ] I25.F5 Known, no step needed: a machine file whose `id` contains `/`, `\`, `..` or control characters
  (only a broken or malicious writer makes one) stops every command that lists machines, with "machine file
  <name>.json: invalid machine name …; fix or remove that file". That includes `status`, `machine list`,
  `machine rm` of that entry, the apps' access screens, and reads by pq-less machines in a hybrid-marker vault.
  The fix is manual: delete `machines/<name>.json` in the vault clone, commit and push.

### I25.A release gate (after the dev-channel run)

- [ ] I25.A1 The dev release lists all 6 `pqvolt-{linux,windows,darwin}-{amd64,arm64}[.exe]`, the 4
  `wolfpkcs11-tpm-{linux-amd64,linux-arm64}.so` / `-{windows-amd64,windows-arm64}.dll` and the 4 `-debug` modules.
  The github-release job log shows "check-release-assets: all 14 required dev-channel assets present". (A missing
  one now fails the job and publishes nothing.) Since item 27 the same job also shows "check-smoke-results: all
  <N> runnable assets passed their smoke tests" (I27.1).

Cleanup: `rm -rf ~/pqtest/i25 ~/.pq/i25-*`.
## Item 24 (PIN and protection levels)

TPM token stores: the rc2 module keeps the token key TPM-sealed under the PIN (24 B: the TPM checks the PIN, with
its dictionary-attack lockout); PBKDF2-HMAC-SHA256 600000 (24 A) is only the KDF of builds without B. Use scratch
homes and scratch token stores only (`WOLFPKCS11_TOKEN_PATH` inside the scratch folder), never your real
`~/.nvolt/pkcs11`, except in 24.C.4 (the real token, last).

- [ ] 24.A.1 PC (PowerShell, scratch home + `$env:WOLFPKCS11_TOKEN_PATH="$env:NVOLT_CONFIG\pkcs11"`, empty folder):
  `pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11` with a test PIN (e.g. `2424`), then
  `pqvolt pkcs11 list` -> the token and the new key are listed. A second command that logs in (e.g.
  `pqvolt machine init --pkcs11 ...` from section 2 with that scratch token) works with the same PIN; a wrong PIN
  -> "CKR_PIN_INCORRECT". Logins are quick (the PIN is checked by the TPM, 24 B).
- [ ] 24.A.2 Same on the Hyper-V VM (`/dev/tpmrm0`, scratch `WOLFPKCS11_TOKEN_PATH`).
- [ ] 24.A.3 (covered by 24.C) A token store made by rc1/p11 is migrated by rc2, see 24.C.

- [ ] 24.D.1 Mac/PC with the YubiKey: `pqvolt pkcs11 list` -> under the PIV token "Protection: PIN in hardware";
  the 9D key shows "key: made on the token" if it was generated with ykman on the card, or "key: existed outside the
  token (imported)" if it was imported (note which; no line at all = the card does not expose CKA_LOCAL pre-login).
- [ ] 24.D.2 PC/VM, built-in TPM: `pqvolt pkcs11 list` -> "Protection: TPM-bound, PIN checked by TPM" (24 B; an rc1
  store not migrated yet shows "TPM-bound key, PIN in software" until its first login); a key made
  with `pkcs11 generate` -> "key: made on the token" (may only show after login; none shown pre-login is fine), a key
  from `pqvolt pkcs11 import` (scratch token only) -> "key: existed outside the token (imported)".
- [ ] 24.D.3 `pqvolt status` on a PKCS#11 machine (scratch home from section 2) -> a "Protection:" line under
  "Machine:" with the same level; on a software machine there is no such line. With the YubiKey unplugged on the
  YubiKey machine -> "Protection: unknown (...)" and status still completes.
- [ ] 24.D.4 VM with SoftHSM (if installed): token -> "Protection: software token".

- [ ] 24.E.1 PC, scratch home, machine whose key is the YubiKey PIV key (section 2 setup, `--pkcs11-uri` of that
  key): `pqvolt machine upgrade` (no `--sealer`) -> fido2 is used as before (no extra line). Linux VM/WSL with the
  YubiKey passed through (optional, only if you set that up): `pqvolt machine upgrade` -> instead of a late failure,
  an error before anything else: "token \"PIV_II\" cannot hold AES-GCM secret keys, the fido2 sealer needs Windows
  (WebAuthn), and the software sealer needs a key file, which this PKCS#11 machine does not have: this machine stays v1
  ..." and no vault is changed.
- [ ] 24.E.2 (only if you have an OpenPGP card or another PKCS#11 card without AES): on Windows,
  `pqvolt machine upgrade --pkcs11-module <its module>` path -> "token \"<label>\" cannot hold AES-GCM secret keys
  (PIV/OpenPGP cards cannot): sealing the ML-KEM seed with fido2 (YubiKey FIDO2) instead", then the YubiKey touch.
- [ ] 24.E.3 An explicit `--sealer tpm` on such a token still fails with the old message (no silent switch).

- [ ] 24.F.1 YubiKey PIV slot 9C (CKA_ALWAYS_AUTHENTICATE): only if 9C already holds a key you may use (never
  generate into 9D; 9C is a signing slot, so skip this if it is empty and note "skipped"). Scratch home, machine on
  the 9C key: `pqvolt machine init --pkcs11 --pkcs11-uri "pkcs11:token=...;id=%02" --pin-mode prompt`, grant it, then
  `pqvolt run -e <env> -- env` -> one PIN prompt, works (pqvolt repeats the PIN per operation itself, no second
  prompt). With `--pin-mode none` instead -> "this key needs the PIN for every use (CKA_ALWAYS_AUTHENTICATE, e.g.
  YubiKey PIV slot 9C) and no PIN was given ...". `ykman piv info` afterwards: PIN tries unchanged (3).
- [ ] 24.F.2 Token removed mid-run: with the YubiKey machine, start `pqvolt run -e <env> -- sleep 1` and pull the
  YubiKey while it waits for the touch/PIN (or right after the PIN prompt) -> an error ending in "the token was
  removed or its session was lost during the operation: reconnect it and run the command again" (not a bare
  "unwrap failed"). Plug it back in, the same command works.
- [ ] 24.F.3 Two tokens with one label (only if you have a second YubiKey; skip otherwise): both plugged in,
  `pqvolt pkcs11 list` -> under each "warning: 2 connected tokens are labelled ..."; any command using the
  YubiKey machine -> "2 connected tokens are labelled \"...\" ... connect only the one you mean"; with one
  unplugged it works.

- [ ] 24.H.1 PC, scratch home + scratch token store: `pqvolt machine init --pkcs11 --pkcs11-module embedded
  --pkcs11-uri "<TPM key URI>" --pkcs11-pin-mode none` -> not refused; one line "pin_mode none: the TPM key cannot be
  copied, but the ML-KEM seal is not machine-bound without a PIN ... use a PIN (--pkcs11-pin-mode prompt) or
  --pkcs11-pin-mode env (NVOLT_PKCS11_PIN) if that matters here". The same line at `pqvolt machine upgrade`.
  With 24 B the line is instead "pin_mode none: the key is bound to this machine: protects against copying, not
  against someone using it", and the token is initialized with an empty PIN: run `pqvolt run` twice (new
  processes) and `pqvolt machine upgrade --sealer tpm` -> all work without a PIN, the key persists.
- [ ] 24.H.2 YubiKey machine with `--pkcs11-pin-mode none` (only if the key's PIN policy allows it, e.g. a
  touch-only key; skip otherwise) -> "pin_mode none: no PIN is asked; whoever holds this token (and touches it, if it
  asks for a touch) can use the key".
- [ ] 24.H.3 With `--pkcs11-pin-mode prompt` or `env`: no "pin_mode none" line at all.

### 24.B TPM-sealed token key (built-in module)

Scratch home + scratch token store, as in 24.A. On Windows use PowerShell `Get-Tpm` (as admin) for the TPM's
dictionary-attack state (LockoutCount, LockoutMax, LockoutHealTime); on the Linux VM `tpm2_getcap
properties-variable` (TPM2_PT_LOCKOUT_COUNTER) if tpm2-tools is installed.

- [ ] 24.B.1 PC: `pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11` (test PIN `2424`), then
  `pqvolt pkcs11 list` -> "Protection: TPM-bound, PIN checked by TPM". Note `Get-Tpm` LockoutCount, then one command
  with a wrong PIN (`$env:NVOLT_PKCS11_PIN="9999"`, `pqvolt pkcs11 list` is not enough: use a command that logs in,
  e.g. `pqvolt machine init --pkcs11 ...` from section 2) -> "CKR_PIN_INCORRECT"; `Get-Tpm` LockoutCount is one
  higher. Right PIN -> works. Do NOT try to reach the lockout on the PC (it is TPM-wide: Windows Hello PIN would
  wait too); swtpm CI covers it (TestSwtpmSealedLockout). Write down LockoutMax / LockoutHealTime.
- [ ] 24.B.2 Copy test: copy the scratch store folder to the Hyper-V VM (or any other TPM machine) and point
  `WOLFPKCS11_TOKEN_PATH` there; with the right PIN a command that logs in fails (CKR_DEVICE_ERROR / function failed:
  the sealed key does not load under another TPM). Back on the PC the original store still works.
- [ ] 24.B.3 `pqvolt pkcs11 set-pin` (scratch home whose machine uses that token): current `2424`, new `5757` twice
  -> "Changed the PIN of token \"wolfPKCS11\" (and its SO PIN, which was the same)"; then a command with `2424` ->
  CKR_PIN_INCORRECT, with `5757` -> works; `pqvolt run` still decrypts.
- [ ] 24.B.4 Empty PIN: 24.H.1 with B (above).
- [ ] 24.B.5 Linux VM (`/dev/tpmrm0`): 24.B.1 and 24.B.3 there (the lockout counter via tpm2-tools, if installed).

### 24.C Migration of p11/rc1 TPM token stores

What happens: the first rc2 command that logs into an old store copies it to
`<config>\pkcs11.backup-pre-tpmseal-<date>`, re-keys it into the TPM-sealed scheme and prints "Migrated the TPM token
store to the TPM-checked PIN scheme (...); backup of the old store: ...". `pin_mode prompt` asks "Choose a new token
PIN (Enter = keep the current one)" (hidden, twice); `env`/`none` keep the PIN and suggest `pqvolt pkcs11 set-pin`.
The first successful vault decrypt afterwards prints "Deleted the pre-migration TPM token backup ..." (also the
item 19 B backup). Hybrid machines with the tpm sealer also get a post-quantum key rotation (warning first; prompt:
asked; env/none: only with `--rotate-pq`). Older binaries cannot use the migrated store.

Windows note: `run -c "..."` runs `sh -c` (not `cmd /c`) and fails with "sh: executable file not found" when no sh is
on PATH. On Windows write the 24.C `run -c "echo %REH%"` steps as `pqvolt run cmd /c echo %REH%`.

Rehearsal first (24.C.1-24.C.3) on a store made by the rc1 binary in a scratch home; the real token only in
24.C.4. Keep the rc1 exe (`nvolt-windows-amd64.exe` from v1.0.25.2-rc1) and the rc2 exe side by side.

- [ ] 24.C.1 PC rehearsal, v1 machine with pin_mode env (like gigabyte-tpm-9MJTPAJ): scratch home
  (`$env:NVOLT_CONFIG="C:\t24c\.nvolt"`, `$env:WOLFPKCS11_TOKEN_PATH` unset so the store is `C:\t24c\.nvolt\pkcs11`),
  `$env:NVOLT_PKCS11_PIN="2424"`, with the rc1 exe: `pkcs11 generate --pkcs11-module embedded --token wolfPKCS11
  --pkcs11-pin-mode env`, `init --pkcs11 --pkcs11-module embedded --pkcs11-uri "pkcs11:token=wolfPKCS11;id=%01;type=private"
  --pkcs11-pin-mode env` in a scratch project folder, `push -k REH=one`. Copy `C:\t24c` to `C:\t24c-orig` (a second
  rehearsal copy). Then with rc2:
  a) `$env:NVOLT_PKCS11_PIN="9999"; pqvolt run -c "echo %REH%"` -> CKR_PIN_INCORRECT, no "Migrated" line, no
     `pkcs11.backup-pre-tpmseal-*` folder; `pqvolt pkcs11 list` still "PIN in software".
  b) `$env:NVOLT_PKCS11_PIN="2424"; pqvolt run -c "echo %REH%"` -> one "Migrated ... (same PIN)" line with the backup
     path, "The token PIN is unchanged ... `pqvolt pkcs11 set-pin`", then "Deleted the pre-migration TPM token
     backup ..." and `one`. `pqvolt pkcs11 list` -> "TPM-bound, PIN checked by TPM". A second `run`: no lines.
  c) The rc1 exe on the migrated store -> fails (expected). The rc1 exe on a copy of the backup made in d).
  d) On `C:\t24c-orig`: `pqvolt run --keep-backup -c ...` -> "Kept the pre-migration TPM token backup ...": point
     the rc1 exe at a COPY of that backup (`$env:WOLFPKCS11_TOKEN_PATH`) -> it decrypts (`one`). Delete the copy.
- [ ] 24.C.2 PC rehearsal, pin_mode prompt + new PIN: another rc1 scratch home made with `--pkcs11-pin-mode prompt`;
  rc2 `pqvolt run ...` -> PIN prompt (old PIN), then "Choose a new token PIN (Enter = keep the current one)": type
  `5858` twice -> "Migrated ... (new PIN)"; next command: the old PIN fails, `5858` works. `--keep-pin` / `--new-pin`
  with `$env:NVOLT_PKCS11_NEW_PIN` on another copy behave as described.
- [ ] 24.C.3 PC rehearsal, hybrid machine (rc1 had hybrid): rc1 scratch home as in 24.C.1, plus rc1
  `machine upgrade --sealer tpm`, push again. rc2 `pqvolt run --rotate-pq -c ...` -> the migration line, the warning
  "Rotating the post-quantum key of machine ... Other vaults this machine is in keep the old key ...", "Upgraded
  in ...", "Destroyed the previous post-quantum sealing key on the token.", the git-history line ("Old wraps in vault
  git history still open with the old pq key ... `pqvolt rotate` ..."), then the secrets. machines/<id>.json in the
  scratch vault has a new pq fingerprint. Without `--rotate-pq` (env mode, on a fresh copy) -> the note "was not
  rotated ... `pqvolt machine upgrade --rotate-pq`" and it still works.
- [ ] 24.C.4 THE REAL TOKEN, gigabyte-tpm-9MJTPAJ (org vault vanlid, v1, pin_mode env), only after 24.C.1 passed:
  1. Close every pqvolt/nvolt process. Back up the store yourself first: `Copy-Item -Recurse
     "$env:USERPROFILE\.nvolt\pkcs11" "D:\pkcs11-before-rc2-$(Get-Date -Format yyyyMMdd)"` (a disk that is not synced
     to OneDrive; delete it after step 4).
  2. With the usual `NVOLT_PKCS11_PIN` (typed into the session's env var, never in a file), in a folder of the
     vanlid vault: `pqvolt pull` (or `pqvolt run -e <env> -- cmd /c echo ok`) with the rc2 exe -> the "Migrated ...
     (same PIN)" line naming `%USERPROFILE%\.nvolt\pkcs11.backup-pre-tpmseal-<date>`, then the decrypt works and
     "Deleted the pre-migration TPM token backup ..." appears. No rotation line (v1 machine).
  3. `pqvolt pkcs11 list` -> "Protection: TPM-bound, PIN checked by TPM"; `pqvolt status` the same.
  4. Recommended: `pqvolt pkcs11 set-pin` -> new PIN; update `NVOLT_PKCS11_PIN` wherever this machine uses it;
     `pqvolt pull` works with the new PIN. Then delete the manual backup from step 1. File History / OneDrive copies
     of `%USERPROFILE%\.nvolt` from before today keep the old, weak protection: delete those versions if you can.
  5. Record: the lines printed, LockoutCount before/after (`Get-Tpm`), timings.
- [ ] 24.C.5 Linux VM: 24.C.1 a)+b) with the rc1 Linux binary on `/dev/tpmrm0` (scratch store).

### 24.G tpm2-pkcs11 (Linux, optional on the VM)

Covered by CI (job tpm2-pkcs11: swtpm + tpm2-abrmd; local `scripts/tpm2pkcs11-test.sh`).

- [ ] 24.G.1 Linux VM with tpm2-pkcs11 installed (`apt install libtpm2-pkcs11-1 libtpm2-pkcs11-tools`, resource
  manager `/dev/tpmrm0`): `tpm2_ptool init; tpm2_ptool addtoken --pid=1 --label=nvolt-t2 --userpin=2424
  --sopin=<so>`, then `TPM2_PKCS11_LOG_LEVEL=0 pqvolt pkcs11 list --pkcs11-module
  /usr/lib/x86_64-linux-gnu/libtpm2_pkcs11.so.1` -> token nvolt-t2 "Protection: TPM-bound, PIN checked by TPM";
  `pqvolt pkcs11 generate --pkcs11-module <that path> --token nvolt-t2 --key-type rsa2048` and a scratch
  init/push/run work; `pqvolt machine upgrade` -> "... cannot hold AES-GCM secret keys ... this machine stays v1".

## Item 26 (machine forget)

Needs a build that contains item 26 (feat/hybrid-mobile 4c1f01e or later: the rebuilt dev.426 test builds above (6898064) have it): Mac `go build -o ~/pqtest/i26/pqvolt ./cmd/pqvolt`; PC/VM a TPM build of the same commit
(`$exe` below). `pqvolt machine forget <id>` deletes this computer's copy of a machine's keys; `--retired` only
what the current identity no longer uses. Vaults are never changed by it. Scratch homes only.

### 26.M Mac: active refusal, confirmation, full forget (local vault)

```sh
P26=~/pqtest/i26/pqvolt
q() { local h=$1; shift; NVOLT_CONFIG=~/.pq/i26-$h "$P26" "$@"; }
rm -rf ~/pqtest/i26/v ~/.pq/i26-*; mkdir -p ~/pqtest/i26/v && cd ~/pqtest/i26/v
q a machine init --name i26a && q a init && q a push -e default -k A=1
q b machine init --name i26b && q b join
B=$(jq -r .id ~/.pq/i26-b/machines/machine-info.json)
q b machine forget $B --yes; echo "exit=$?"
q b machine forget $B --force </dev/null; echo "exit=$?"
echo yes | q a machine rm $B
q b machine forget $B          # first answer y, then run it again and type yes
ls -a ~/.pq/i26-b ~/.pq/i26-b/machines
```

- [ ] 26.M1 First forget: the plan "Forget machine i26b-… on this computer (local only; vaults are not changed)",
  "Will delete:" with "private key file: …/i26-b/private_key.pem (pqvolt's copy, in its config folder)" and
  "machine info: …/machine-info.json (this computer's identity)"; then exit 1: "refusing: machine i26b-… is still
  in …/pqtest/i26/v/.nvolt; remove it first ('pqvolt machine rm i26b-…' from a machine with access), or pass
  --force. These are this computer's copies as last pulled; they may be stale (nothing deleted)".
- [ ] 26.M2 `--force` without a terminal: "--force: machine i26b-… is still in …" warning, then "refusing to delete
  without confirmation: stdin is not a terminal; pass --yes (nothing deleted)", exit 1; both files still there.
- [ ] 26.M3 After `machine rm`: no refusal; "Delete the 2 item(s) above? This cannot be undone. (type yes)". `y` ->
  "Aborted", "aborted at the confirmation prompt: nothing deleted", exit 1. Again with `yes` -> "✓ Deleted
  …/private_key.pem", "✓ Deleted …/machine-info.json", "This computer has no pqvolt identity any more; 'pqvolt
  init' or 'pqvolt join' creates a new one." `ls`: no `private_key.pem`, `machines/` empty.
- [ ] 26.M4 `q b machine forget $B` once more -> "Nothing to forget: this computer holds no key material of machine
  i26b-…", exit 0.

### 26.K Mac: SSH key file referenced with --privkey is never touched

```sh
ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -f ~/pqtest/i26/rsa
cp ~/pqtest/i26/rsa ~/pqtest/i26/rsa-ossh && ssh-keygen -q -p -N '' -P '' -f ~/pqtest/i26/rsa-ossh   # same key, OpenSSH format
q r machine init --name i26r --privkey ~/pqtest/i26/rsa && q r join
R=$(jq -r .id ~/.pq/i26-r/machines/machine-info.json); echo y | q a machine grant $R -e default
q r machine upgrade --sealer software
shasum -a 256 ~/pqtest/i26/rsa-ossh > ~/pqtest/i26/before.txt
q r rebind --software --privkey ~/pqtest/i26/rsa-ossh       # answer n at "Forget it now?"
q r machine forget --retired                                # type yes at a REAL terminal (piped stdin is refused; use --yes in scripts)
ls -ld ~/.pq/i26-r/private_key.pem; shasum -a 256 -c ~/pqtest/i26/before.txt
q r run -e default -c 'echo A=$A'
echo yes | q a machine rm $R && q r machine forget $R --yes
shasum -a 256 -c ~/pqtest/i26/before.txt; ls ~/pqtest/i26/rsa-ossh
```

- [ ] 26.K1 rebind: "✓ i26r-… now backed by the key file …/rsa-ossh", "…/private_key.pem still holds a copy of the
  same key; …", then "This computer still holds key material machine i26r-… no longer uses (1 item(s)); it can
  still open old wraps in the vault's git history.", the plan with the private key file, "Forget it now? [y/N]:";
  `n` -> "Kept. Remove it later with: pqvolt machine forget --retired".
- [ ] 26.K2 `forget --retired`: one item "private key file: …/private_key.pem (pqvolt's software copy; the machine
  now uses another backing; replaced by the folder that names the key file, …)"; `yes` -> "✓ Deleted …". `ls -ld`
  shows a directory (the key-file guard); `shasum -c` -> `OK`; `run` prints `A=1`.
- [ ] 26.K3 Full forget after `machine rm`: "Not touched: - key file: …/rsa-ossh  your key file (referenced in place
  with --privkey): never touched"; the guard, sealed seed and machine-info are deleted; `shasum -c` -> `OK`, the file
  is still there.

### 26.T PC: TPM key, rebind both ways, objects destroyed (PowerShell, scratch home)

```powershell
Home .pq-i26 $TPMPIN                                  # new, empty
ssh-keygen -q -t rsa -b 2048 -m PEM -N '""' -f "$env:TEMP\pq-i26.pem"   # RSA-2048 (every TPM imports it)
& $exe machine init --name pc-i26 --privkey "$env:TEMP\pq-i26.pem"        # pqvolt keeps a copy in private_key.pem
& $exe pkcs11 import --pkcs11-module embedded --token wolfPKCS11 --id 26 --privkey "$env:NVOLT_CONFIG\private_key.pem" --pkcs11-pin-mode prompt
& $exe rebind --pkcs11 --pkcs11-module embedded --pkcs11-uri "pkcs11:token=wolfPKCS11;id=%26;type=private" --pkcs11-pin-mode prompt
#   answer n at "Forget it now?"
& $exe rebind --software
#   answer y at "Forget it now?" (asks for the token PIN)
& $exe pkcs11 list
Get-Content "$env:NVOLT_CONFIG\retired\*.json" -ErrorAction SilentlyContinue
```

- [ ] 26.T1 `rebind --pkcs11`: the offer lists "private key file: …\private_key.pem (pqvolt's software copy; …)"
  (no `rm …` line any more); `n` -> "Kept. Remove it later with: pqvolt machine forget --retired".
- [ ] 26.T2 `rebind --software`: the offer lists "token key: key pair id 26 on token "wolfPKCS11" (the old copy of
  this machine's key), and nvolt-pq-seal-<id> / nvolt-pq-seal-<id>.old there if present"; `y` + PIN -> "✓ Destroyed
  key pair id 26 on token "wolfPKCS11" (2 object(s))" and "✓ Deleted …\retired\<id>.json". `pkcs11 list` no
  longer shows id 26 (other keys unchanged); the `retired` folder is empty; `private_key.pem` is still there.
- [ ] 26.T3 pin_mode env: repeat 26.T on a fresh home with `--pkcs11-pin-mode env` -> no question, one line "…
  Remove it with: pqvolt machine forget --retired"; `$env:NVOLT_PKCS11_PIN=$TPMPIN; & $exe machine forget
  --retired --yes` destroys id 26.
- [ ] 26.T4 Hybrid TPM machine: on `.pq-p256` (tpm sealer, from T4) `& $exe machine upgrade --rotate-pq`: after
  "Destroyed the previous post-quantum sealing key on the token." no forget offer (a finished rotation leaves
  nothing); `& $exe machine forget --retired` -> "Nothing to forget: …".

### 26.Y PC: YubiKey slot untouched

```powershell
ykman piv info > yk-i26-before.txt
Home .pq-yk $PIVPIN
& $exe machine forget <yk-id>                          # the Y2 machine; answer anything but yes
ykman piv info > yk-i26-after.txt; Compare-Object (gc yk-i26-before.txt) (gc yk-i26-after.txt)
```

- [ ] 26.Y1 The plan lists "Only pqvolt's local reference is removed (hardware untouched): - PIV key: key pair id 24
  on token "<label>"  PIV card / YubiKey: the slot is untouched (managing it is the owner's job, e.g. ykman); only
  pqvolt's reference goes" and nothing under "Will delete" on the card (if `<yk-id>` is still in the test vault it
  is refused first: fine, the plan was shown). Abort. `Compare-Object` prints nothing.
- [ ] 26.Y2 (Done for real in 10.C.) After the machine is removed from the vault, `machine forget <yk-id> --yes`
  prints "… : untouched (PIV/YubiKey); pqvolt's reference is removed"; slot 95 still listed by `pkcs11 list`.

### 26.S Mac: Secure Enclave + keychain item (done for real in 10.C)

- [ ] 26.S1 `pq m-se machine forget <mac-se id>` while mac-se is still in the test vault: the plan lists "keychain
  item: login keychain item nvolt-pq / <id>", "Secure Enclave key: …/se/<id>.key (the key is unusable without it)",
  "sealed seed: …/pq/<id>.sealed" and machine-info, then the refusal naming the clone under `~/.pq/m-se/orgs/…` and
  "git -C … pull". Over ssh with a locked login keychain the keychain line is under "Not touched" with "could not
  check the login keychain (…); unlock it and run forget again".

---

## Item 27 G (app tests on hosted emulators/simulators)

CI jobs `android-emulator` and `ios-ui` (ci.yml) run on non-draft PRs that touch the apps, pushes, tags and
manual runs. What they cover, so the phone sections above no longer test it by hand: repo list (names only),
join with the machine ID, reveal, copy (Android: sensitive clip), clipboard expiry, Lock, background -> locked
and value gone, re-unlock; on BOTH platforms one path runs the real Go core on a local fixture vault with a
software key. Not covered (stays above): Secure Enclave, StrongBox, real Face ID/fingerprint prompts, camera
QR scanning, FLAG_SECURE/app-switcher cover, install/signing, real GitHub.

- [ ] 27G.a After 27 A–F/H merged (top-level `on:` with workflow_dispatch), when you authorize it:
  `gh workflow run ci.yml --ref feat/hybrid-mobile` -> jobs **Android emulator tests (connectedAndroidTest)**,
  **iOS UI tests (iPhone 17)** and **iOS UI tests (iPad Air 11-inch (M3))** green. In the Android job log:
  "Starting 10 tests" / "Finished 10 tests" (HwTest is filtered on the emulator).

---

## 10. Results

---

## Item 27 (CI runs what we ship)

What CI now covers, so it is not repeated here: every release binary and TPM module is started on its own
runner before github-release may publish (linux amd64/arm64 incl. tpm-static and no-pkcs11-static, windows
amd64/arm64 exe + DLL, darwin arm64 and darwin amd64 on an Intel runner): version, loading the built-in TPM
module (no TPM on the runner: a clean `C_Initialize: CKR_…` error, never a crash), a software round trip and
the hybrid round trip with the software sealer in a throwaway local vault. Native `go test` on Windows
amd64/arm64, Linux arm64 and macOS; the swtpm TPM suite on Linux amd64 and arm64 with the module built by the
release recipe. Still only here: every real TPM (PC 2.T, VM 4), YubiKey (2.Y), Secure Enclave / keychain
(1.6-1.7), StrongBox and the phones (5, 6), org-vault git pushes and grants across machines (7, 8). Ledger
table: `2026-12-rulings-and-ledger.md`, "rc2 item 27".

- [ ] I27.1 After the dev-channel run (Actions -> "Build and Release Binaries" -> the run): the six
  "Smoke <target>" jobs are green; each job summary has a table with `pass` for every artifact of that target
  (pqvolt binary, variants, wolfpkcs11 module and its -debug module) and a "Module load" column `no-TPM
  (C_Initialize: CKR_…)` (darwin: `no-embedded-module`, no-pkcs11-static: `stub`). The github-release log shows
  "check-smoke-results: all <N> runnable assets passed their smoke tests".
- [ ] I27.2 Windows TPM probe: a CI run with the heavy jobs (non-draft PR, tag, or "Run workflow" on CI) has two
  "Windows TPM probe" jobs; their summaries say whether `Get-Tpm` saw a TPM and what our module did. If both say
  "TPM suite: skipped", hosted Windows runners have no TPM and section 2.T stays the only Windows TPM test
  (expected). If one says "runs", its "TPM round trip" step must be green; note it in section 10.

## Item 28 (docs read-through: everything user-facing says pqvolt)

Needs a build that contains item 28 (28a docs + 28b strings merged). Read as a new user would, with the real
binary next to you; every command quoted in a doc must exist with those flags (`pqvolt <cmd> --help`). The
`nvolt` alias, `.nvolt/` / `~/.nvolt`, `NVOLT_*` (with `PQVOLT_*` aliases) and the on-disk/key-store names stay
(KEEP list: `2026-12-rulings-and-ledger.md`, "rc2 item 28 (KEEP list)").

- [ ] 28.1 `pqvolt --help` and `--help` of every command and subcommand (TPM/pkcs11 build): product name pqvolt
  everywhere; the only nvolt mentions are the root help's attribution ("based on nvolt by iluxav", the `nvolt`
  alias), `.nvolt`/`~/.nvolt`, `NVOLT_*`, the `nvolt://` link, the default key label `nvolt`, `nvolt-se`, upstream
  nvolt. Example commands copy-paste and run (scratch home).
- [ ] 28.2 README.md, docs/index.html, docs/docs.html: features, security model, commands and install match
  rc2 and `--help`; install only via this fork's `install.sh` / GitHub releases, never nvolt.io or
  install.nvolt.io; upstream attribution and the "not affiliated" notice present; no docs/CNAME.
- [ ] 28.3 docs/pkcs11-yubikey-runbook.md: run its commands on the PC with the YubiKey (Windows native topology
  at least): `pqvolt pkcs11 list`, `pqvolt init|join --pkcs11 --pkcs11-module … --pkcs11-uri …`; the flags exist
  and behave as written (no `pkcs11 use`, no `--module`/`--uri`).
- [ ] 28.4 build/pkcs11/README.md, deploy/signer/README.md, SECURITY.md: commands and file names match the repo
  (`./cmd/pqvolt`, `pqvolt-*` assets, `--pkcs11-module embedded`).
- [ ] 28.5 `install.sh` output on a fresh Linux/WSL user dir: says pqvolt, creates the `nvolt` alias, prints
  `pqvolt --help` as the next step.
- [ ] 28.6 Error and hint texts seen during the full test (sections 1-9): note any that still say nvolt where it
  is not a KEEP name (e.g. "needs `pqvolt machine upgrade`" in CLI and apps).
- [ ] 28.7 `scripts/check-user-facing-names.sh --all` on the merged tree: exit 0; skim the "ok" lines (allowed
  mentions) for anything that is not a KEEP name.

---

## Item 29 (fido2 sealer on macOS and Linux)

Needs a build with item 29 on the PC and the Mac (Mac: the `pqvolt-darwin-<arch>` binary, i.e. `-tags pkcs11`;
Linux: `pqvolt-linux-<arch>`, never `-no-pkcs11-static`). The ONE YubiKey moves between the PC and the Mac; this
is the only part that proves the byte compatibility on real hardware (CI and the fixed vectors in
`testdata/fido2/` use a fake authenticator and an emulated webauthn.dll). Before you start:
`ykman fido credentials list > fido-i29-before.txt` and `ykman piv info > piv-i29-before.txt` (either OS).

Mac setup: `brew install libfido2 opensc` (OpenSC for the PIV key, libfido2 for the seal). The FIDO2 PIN is asked
in the terminal on the Mac ("🔑 Enter the security key's FIDO2 PIN"), in the Windows Security dialog on the PC.
Never type it wrong more than once in a row (3 in a row block it until re-insert; 8 in total lock FIDO2).

**29.1 Sealed on Windows, opened on the Mac**

The PC sealed `<yk-id>`'s seed in Y4 (fido2, published in the vault). Move the YubiKey to the Mac:

```sh
pq m-yk join --pkcs11 --pkcs11-module "$(brew --prefix)/lib/opensc-pkcs11.so" \
  --pkcs11-uri "pkcs11:token=<label>;id=%24;type=private" --pkcs11-pin-mode prompt vanlid/nvolt-test-vault
pq m-yk pull -p wintest -e default
pq m-yk run -p wintest -e default -- sh -c 'echo $GREETING'
```

- [ ] 29.1a join: "This key is already registered in the vault as machine <yk-id>; using that identity", then
  "Touch the security key to unlock the ML-KEM seed...", the FIDO2 PIN prompt, one touch, "Recovered the pq
  seed from the vault (sealer fido2); cached locally". No second machine in `machines/`.
- [ ] 29.1b pull/run print `hello-from-tpm` (hybrid-v1 wrap, opened with the seed the PC sealed).
- [ ] 29.1c Optional: `pq m-yk machine info` shows sealer fido2; `~/.pq/m-yk/pq/<yk-id>.sealed` is byte-identical
  to the PC's `.pq-yk\pq\<yk-id>.sealed` (`shasum` / `Get-FileHash`): both are the published blob.

**29.2 Sealed on the Mac, opened on Windows (the reverse)**

```sh
pq m-yk machine upgrade --rotate-pq      # on the Mac: new ML-KEM key, sealed with fido2 here, published
```

- [ ] 29.2a The Mac creates a NEW non-resident credential: "Touch the security key to create the FIDO2
  credential ..." (PIN once for the run), then touches to derive/verify; the rotation completes and the vault's
  `machines/<yk-id>.json` has a new `pq.fingerprint` and a new `pq.sealed_seed` (sealer fido2).
- [ ] 29.2b Move the YubiKey back to the PC. In `.pq-yk2` (or `.pq-yk`): delete `pq\<yk-id>.sealed`, then
  `& $exe pull -p wintest -e default` -> Windows Security prompt (touch + PIN), "Recovered the pq seed from the
  vault (sealer fido2)", `hello-from-tpm`. This is the Mac-sealed blob opening through webauthn.dll.
- [ ] 29.2c `ykman fido credentials list` equals `fido-i29-before.txt` (non-resident credentials are not stored
  on the key) and `ykman piv info` equals `piv-i29-before.txt` (9D untouched).

**29.3 Auto choice and the missing-library message (Mac)**

- [ ] 29.3a A fresh PIV home with the YubiKey: `pq m-yk3 machine init --pkcs11 --pkcs11-module
  "$(brew --prefix)/lib/opensc-pkcs11.so" --pkcs11-uri "pkcs11:token=<label>;id=%24;type=private"` then
  `pq m-yk3 machine upgrade` (auto) -> sealer fido2 (no "needs Windows"). Cancel at the first touch prompt if
  you do not want another machine in the vault (do not `join`).
- [ ] 29.3b `LIBFIDO2_PATH=/nonexistent pq m-yk3 machine upgrade` -> error: the token cannot hold AES-GCM keys,
  "the fido2 sealer needs libfido2 ... `brew install libfido2`", the machine stays v1. Nothing written.

**29.4 Linux (optional, only with a Linux box where the YubiKey can be plugged in; not the Hyper-V VM)**

- [ ] 29.4a `sudo apt install libfido2-1 opensc` (libfido2-1 also installs the udev rules `70-u2f.rules`;
  re-plug the key). Same as 29.1 with `--pkcs11-module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so` -> recovers
  and pulls. Without the udev rules (as a normal user) the error names them.
- [ ] 29.4b The `pqvolt-linux-<arch>-no-pkcs11-static` binary: `--sealer fido2` -> "this pqvolt build has no
  FIDO2 support ... use the pqvolt-linux-<arch> release binary".

Report: which prompts appeared, 29.1b/29.2b output, the two ykman comparisons, and the 29.3b message.

---

## 10. Results

| # | Area | Result (pass / fail / skipped) | Notes (error text, counts, TPM AES-256 or -128, prompt counts) |
|---|---|---|---|
| 0 | Prerequisites, hashes, version | pass (Mac) | SHA256SUMS all OK; v1.0.25.2-dev.352.gb57d876 |
| 1.2-1.5 | Mac SSH import, passphrase, classical grants | pass (1.4a-c done via pty in 10.M2) | see 10.M, 10.M2 |
| 1.6-1.7 | Mac Secure Enclave, keychain sealer | pass, no dialogs; 1.6c wording differs | see 10.M |
| 1.8 | status / rm / --no-rotate / rotate | pass | see 10.M |
| 1.9 | tampered sealed seed (optional) | pass | see 10.M |
| T1 | TPM RSA: backup line, 3x20 | pass (substitute) | Backup line + `pkcs11.backup-done` seen on first command. The plan's `.nvolt-c-test` holds no machine; m-Gigabyte-jcgTChP (`.nvolt-c-rep-nvolt-1`) has an unknown PIN, so 3x20 ran on the migrated rc1 RSA store from 24.C.1: 0/60 |
| T2 | TPM P-256 classical, 3x20 | pass | Fresh home `.pq2-p256`, test PIN, own project `pctest`. Generate/refusal/join OK, wrap classical-v1/p256-ecdh, 0/60. `list -v` (env PIN) still shows "curve hidden until login" (finding e) |
| T4-T5 | TPM sealer, publish, fresh home, lost cache, 3x20 | pass | sealer tpm, AES-256 (no -128 line), sealed_seed {tpm,1}, NVPQ2, hybrid-v1, 0/60. T5: same ID, "Recovered the pq seed from the vault (sealer tpm)", lost cache restored |
| T6 | TPM RSA hybrid, 3x20 | pass (substitute) | New RSA-2048 TPM machine `.pq2-rsa`: grant, sealer tpm + publish, 0/60, 7x granted (by-tpmrsa) |
| T7 | TPM P-384, P-521 refusal, import refusal | pass / minor | P-384 created + joined. P-521 refused with the expected text, but an initialized empty store is left behind (finding c). Import refusal not run |
| 2.H | old phone machines removed | pass | Refused for demo/default (no access), then `--no-rotate`: removed, "Rotation pending: demo/default …" in status |
| Y1-Y3 | YubiKey list, P-256 classical join/grant | **FAIL** | List OK (slot 95 shown as `EC P-256 id 24`, no slot labels; no KEY_HISTORY needed). Enrolment of slot 95 fails: "failed to enroll PKCS#11 key: no RSA private key found for id 18" (finding 2). `join --pkcs11` then creates a software identity (finding 3) |
| Y4-Y5 | fido2 upgrade, fresh home recovery | Y4 pass (on a software machine) / Y5 blocked | fido2 sealer: 3 prompts (dialog offers Security key + Android, never Windows Hello: finding 4), published {fido2,1}, NVPQ2, hybrid-v1, 2 runs touch+PIN OK. Y5 blocked by finding 2 |
| Y6 | 9D read-only (optional) | | |
| Y9 | YubiKey unchanged | pass (PIV) | `ykman piv info` equals the before-snapshot (9D same). The FIDO list needs an admin shell (ykman on Windows): not compared |
| 3 | WSL file keys, adoption (optional, CI covers) | | |
| 4 | VM vTPM P-256 / RSA / embedded, 3x20 | classical pass / **hybrid FAIL** | Classical 0/60 0/60 0/60. After `machine upgrade --sealer tpm`, every run fails: "sealing key nvolt-pq-seal-<id> is not on this token" (finding 1, regression vs rc1, both Linux builds) |
| 5 | Pixel | | |
| 6 | iPad (iPhone optional), Mac no-biometry refusal | pass (trimmed) | 2026-12-06, dev.426 IPA, pctest/default instead of phonetest: 6.1c, 6.2b2, 6.2c, 6.3a-e, 6.4a, version pass; 6.2b + 6.5 skipped (shared Go + simulator UI tests); 6.4b tap-to-grant and 6.6a new About text changed after the round, covered by CI (unit + iOS UI tests); 6.6b not run. See ledger |
| 7.3 | matrix classical | | cells failed: |
| 7.H | matrix hybrid | | |
| 8.1 | rc1 fail-closed | | error text: |
| 8.2 | hybrid policy refusals | | final policy: |
| 9 | signer (optional) | | |
| I25 | item 25: B1-B3, D1-D2, F1-F4, A1 | B1-B3, D1-D2, F1-F3 pass (Mac); F4, A1 not run | see 10.M |
| I27 | item 27: smoke summaries, Windows TPM probe | | TPM on hosted Windows: yes / no |
| 26 | machine forget: M1-M4, K1-K3, T1-T4, Y1-Y2, S1, 10.C forget | PC: T1 pass, T2 offer OK, T3 pass, T4 minor, Y1 pass | T2's `y` landed as no (blind prompts), so deletion is covered by T3. T4: after rotate-pq, still offers `nvolt-pq-seal-<id>.old (if present)` (finding g). Mac rows: Mac session |
| 28 | docs read-through: 28.1-28.7 | | nvolt left in: |

### 10.M Mac run (automated, 2026-12-05, binary tpm2/mac/pqvolt dev.352.gb57d876)

All via `pq()` with scratch homes `~/.pq/m-*`, test vault `vanlid/nvolt-test-vault`, HTTPS rewrite for git. Helper env: `~/pqtest/pqtest-env.sh`.

- 0: `shasum -a 256 -c SHA256SUMS` all OK; version v1.0.25.2-dev.352.gb57d876. PASS.
- 1.1 PASS (15 private + 15 `.pub`).
- 1.2a-d PASS: 7 machines init (messages as documented, `private_key.pem` is a directory with README-pqvolt.txt), 7 joins OK, `machine list` shows all 7. grantees.txt: mac-ed-FpZIthQ, mac-rsa2k-Pw0UAWG, mac-rsa3k-Y_PbQTi, mac-rsa4k-U+fYqHQ, mac-p256-acQEiP5, mac-p384-PyR59Jg, mac-p521-+RIpxXg. Vault copy `has(key_source)` true, `.key_source.path` null. (Note: joins ran while policy was still hybrid and worked.)
- 1.3 PASS: hybrid -> v1, committed and pushed, reads back `min_scheme: v1`.
- 1.4b PASS: no variable, no tty -> "Error: key file ...ecpp: a passphrase is needed but stdin is not a terminal (set NVOLT_SSH_KEY_PASSPHRASE for non-interactive use)", exit 1, home not created. With variable and `</dev/null` -> initialized. The edpp/rsapp/ecpp homes were created and joined with the variable (not typed).
- 1.4a, 1.4c SKIPPED (need a typed passphrase at a terminal, see human list).
- 1.5a PASS: 9 grants, 9 pulls print `WHO=by-mac` (incl. the 3 passphrase homes via the variable). 1.5b PASS: `by-mac scrubbed`. 1.5c PASS: rsa*/rsapp `1 v1 -`; p256/p384/p521/ecpp `2 classical-v1 p*-ecdh`; ed/edpp `2 classical-v1 x25519`. 1.5d PASS (keys.sha256 all OK).
- 1.6a PASS (`Machine initialized (Secure Enclave, hybrid)`, p256 Secure Enclave, sealer keychain; no dialog). 1.6b PASS (`unknown --key-type "p384" (rsa or p256)`). 1.6c PASS with wording difference: `machine upgrade` -> "machine mac-se-... is a p256 machine that already has its ML-KEM key (created by `pqvolt machine init`); nothing to upgrade"; `--publish-sealed` gives the SAME message, not a "keychain seed not exportable" refusal. 1.6d PASS: join OK, push, 7x "Access granted". Reading not checked here (section 7).
- 1.7 PASS: `upgraded ... (sealer keychain)`; `--publish-sealed`: "Error: --publish-sealed: the keychain sealer keeps the seed in the login keychain (not exportable), so it cannot be published". No dialog. Keychain `nvolt-pq` items now: 2 (mac-se, mac-kc), cleanup in 10.C.
- 1.8 PASS: t1/t2/t3/spare init+join, grants; `machine rm T1 T2` -> "(yes/no)", "Master key rotated once in: schemes/by-mac", one commit; `--no-rotate T3` -> "WARNING: Key rotation pending ..."; (first status view was truncated, repeated with spare) status shows "Rotation pending: schemes/by-mac: removed mac-spare-fteNc7r (2026-12-05 by mac-ed-FpZIthQ) can still decrypt with the old key; run `pqvolt rotate -p schemes -e by-mac`"; after `rotate` 0 pending lines; mac-p384 pull prints WHO=by-mac; self-rm refused: "refusing to remove the current machine (mac-ed-FpZIthQ): run 'pqvolt machine rm' from another machine". Note: status "Access" cells show `classical` for classical-v1 wraps (doc 1.8a says `v2`); mac-spare was re-joined afterwards (registered again, no access).
- 1.9 PASS: "... published copy: seal: sealed seed belongs to machine "tb-WwuPhgq", not "ta-0lsmVlH"".
- I25.B1-B3 PASS (exit 1, message as documented, A=1 not printed; status "Policy: min_scheme hybrid" + "1 v1 wraps remain (policy hybrid)"; upgrade "1 wrap(s) rewritten as v2", then A=1).
- I25.D1-D2 PASS (exit 1 without --force; with --force the WARNING, "Removed", `wrapped_keys/solo/` empty, machines/ = i25a + marker).
- I25.F1 PASS ("Aborted", "aborted at the confirmation prompt: access not granted", exit 1; machine rm: "... nothing removed", exit 1). F2 PASS ("Vault is functional but has warnings"). F3 PASS (org vault: "Can access 'schemes/by-mac'", "Vault structure is valid"; warnings: .gitignore missing, no access to demo/default and wintest/default). F4 not run (needs section 8.2). A1 not run (release gate).
- 26.M1-M4 PASS, but NOTE: the confirmation needs a real terminal. `echo yes | ... machine forget` is refused ("refusing to delete without confirmation: stdin is not a terminal; pass --yes (nothing deleted)", exit 1), so the doc's `echo yes | q a machine rm` works for `machine rm` but the `forget` prompts were driven through a pty (python pty helper `~/pqtest/ptyrun.py`): `y` -> Aborted, exit 1; `yes` -> both files deleted, message as documented; again -> "Nothing to forget: this computer holds no key material of machine ...", exit 0.
- 26.K1-K3 PASS (also via pty): rebind output as documented, `n` -> "Kept. Remove it later with: pqvolt machine forget --retired"; `forget --retired` deleted private_key.pem, `ls -ld` shows a directory, shasum OK, run A=1; full forget (repeated in home i26-s because the first full forget's output was swallowed): "Not touched: - key file: .../rsa-ossh your key file (referenced in place with --privkey): never touched", sealed seed, key-file reference and machine-info deleted, shasum OK.

Human list (Mac): 1.4a (typed passphrases), 1.4c (variable ignored at a terminal), Item 29 fido2 touches, sections 5/6/9. 1.6/1.7 needed no human here.
### 10.M2 Mac re-run after the test vault reset (automated, 2026-12-05, binary tpm2/mac/pqvolt dev.370.g033fb9e)

Same method as 10.M (`pq()` scratch homes `~/.pq/*`, test vault `vanlid/nvolt-test-vault`, HTTPS rewrite, passphrase and forget prompts driven through `~/pqtest/ptyrun.py`). Vault was reset to README only (68824c4); old homes moved to `~/pqtest/old-20261205-200236/`. Test keys unchanged (`keys.sha256` all OK after 1.5). The PC was pushing to the same vault at the same time (see findings 1 and 2).

- 0 PASS: `shasum -a 256 -c SHA256SUMS` all OK, banner `v1.0.25.2-dev.370.g033fb9e`.
- 1.2a-d PASS: 7 inits (messages as documented, `private_key.pem` is a directory with README-pqvolt.txt), 7 joins "Machine committed and pushed". `machine list` right after the joins showed only the PC machines and `mac-ed` (it does not pull; after a `git pull` all 7 appear). IDs (same as 10.M, same keys): mac-ed-FpZIthQ, mac-rsa2k-Pw0UAWG, mac-rsa3k-Y_PbQTi, mac-rsa4k-U+fYqHQ, mac-p256-acQEiP5, mac-p384-PyR59Jg, mac-p521-+RIpxXg. `has(key_source)` true, `.key_source.path` null.
- 1.3 PASS with a note: the reset vault has no `policy.json`; `vault policy` already prints `min_scheme: v1` (default), and `--min-scheme v1` says "Vault policy is already min_scheme v1; nothing to do". Nothing committed. grantees.txt written (7 lines), copied to `~/dev/work/pc-worker/grantees.txt`, `tasks/mac-grantees-ready2.txt` written 20:03:31.
- 1.4a PASS (typed through a pty, nothing echoed): ed25519 `edpp` with Enter x3: "Enter passphrase for ...edpp:", "Bad passphrase, try again for ...edpp:" twice, then "Error: wrong passphrase for ssh key /Users/willy/pqtest/keys/edpp (3 attempts)", exit 1, `~/.pq/m-edpp` not created (fix c031473 works). RSA `rsapp`: x, y, z -> same sequence + "(3 attempts)", exit 1, nothing created; then `pq-test-pass` -> initialized (mac-rsapp-0SDfsOG). edpp with `pq-test-pass` -> mac-edpp-R+YKHRr.
- 1.4b PASS: no variable, `</dev/null`: "Error: key file ...ecpp: a passphrase is needed but stdin is not a terminal (set NVOLT_SSH_KEY_PASSPHRASE for non-interactive use)", exit 1, home not created. With variable: initialized (mac-ecpp-WvbRvln).
- 1.4c PASS: `NVOLT_SSH_KEY_PASSPHRASE=pq-test-pass pull` at a pty for `m-ecpp` still printed "Enter passphrase for .../ecpp:" and needed the typed answer. Note: `join` does not need the private key, so it never prompts for the three passphrase homes (the doc says "hidden prompt each"); `pull`/`run` prompt (edpp, rsapp: one prompt each).
- 1.5a-d PASS: 9 grants "Access granted"; 9 pulls print `WHO=by-mac`; 1.5b `by-mac scrubbed`; 1.5c rsa2k/3k/4k/rsapp `1 v1 -`, p256/p384/p521/ecpp `2 classical-v1 p*-ecdh`, ed/edpp `2 classical-v1 x25519`; 1.5d keys.sha256 all OK.
- 1.6a-d PASS: `pqvolt-se version` `{"version":"1"}`; init "Machine initialized (Secure Enclave, hybrid)" mac-se-bvYTSbr, sealer keychain, no dialog; p384 refusal `unknown --key-type "p384" (rsa or p256)`, home not created; upgrade and `--publish-sealed` both "machine ... is a p256 machine that already has its ML-KEM key (created by `pqvolt machine init`); nothing to upgrade" (wording as in 10.M); SE granter row push + 7x "Access granted". First `join` of mac-se failed to push (finding 1).
- 1.7 PASS (after cleanup): the first attempt hit the keychain item `nvolt-pq/mac-kc-tvNf76Z` left over from the earlier run (same key -> same machine ID): "Error: seal pq seed: keychain item nvolt-pq/mac-kc-tvNf76Z already holds a different seed; refusing to overwrite it (v2 wraps may still need it). Remove it only if you are sure: security delete-generic-password -s nvolt-pq -a mac-kc-tvNf76Z ..." (correct fail-closed behaviour). Because that step needed it, I deleted that one test item, moved the half-done home to `old-.../m-kc-first-attempt`, removed the machine from the vault (`machine rm`), re-init + join. Then "Machine mac-kc-tvNf76Z upgraded: pq SHA256:cB1JLKW8... (sealer keychain), 0 wrap(s) rewritten as v2"; `--publish-sealed`: "Error: --publish-sealed: the keychain sealer keeps the seed in the login keychain (not exportable), so it cannot be published". Side observation: in the first attempt the plain `upgrade --publish-sealed` (default sealer) succeeded with sealer software after the keychain upgrade had failed, i.e. a classical machine gets a software ML-KEM key on `--publish-sealed` alone.
- 1.8 PASS (needed a retry, finding 2): t1/t2/t3/spare init + join; 3 grants; first `status` policy v1 with cells `v1`/`classical`/`v2` (classical-v1 shows `classical`, doc 1.8a says `v2`, same as 10.M); `machine rm T1 T2` -> "(yes/no)", "Master key rotated once in: schemes/by-mac", one commit; `--no-rotate T3` -> "WARNING: Key rotation pending: the removed machines can still decrypt with the old master key until you run 'pqvolt rotate' (shown by 'pqvolt status')", status "Rotation pending: schemes/by-mac: removed mac-t3-DgISizm (2026-12-05 by mac-ed-FpZIthQ) can still decrypt with the old key; run `pqvolt rotate -p schemes -e by-mac`"; after `rotate` no pending line, pulls of p384/rsa2k/ed print `WHO=by-mac`; self-rm: "Error: refusing to remove the current machine (mac-ed-FpZIthQ): run 'pqvolt machine rm' from another machine". mac-spare registered, no access.
- 1.9 PASS: "... published copy: seal: sealed seed belongs to machine "tb-WwuPhgq", not "ta-0lsmVlH"".
- I25.B1-B3 PASS (exit 1, "wrap is not hybrid: machine i25a-_gWO4a4 holds a v1 wrap in environment default, but the vault policy requires hybrid; refused (fix: ...)", A=1 not printed; status "Policy: min_scheme hybrid" + "1 v1 wraps remain (policy hybrid)"; upgrade "1 wrap(s) rewritten as v2", then A=1).
- I25.D1-D2 PASS (D1 exit 1 "refusing: removing i25b-j3YByjY would leave no machine holding the key of solo ... (nothing changed)"; D2 --force WARNING, "Removed", `wrapped_keys/solo/` empty, machines/ = i25a + marker).
- I25.F1 PASS ("Aborted", "aborted at the confirmation prompt: access not granted", exit 1). F2 PASS ("Vault is functional but has warnings"). F3 PASS (org vault: "Vault structure is valid", "Can access 'schemes/by-mac'", by-se, by-tpm256, by-tpmrsa; warnings: .gitignore missing, no access to pctest/default, mac-kc and mac-spare have no wraps). F4, A1 not run.
- 26.M1-M4 PASS (M1 plan + "refusing: machine i26b-wmIPiMV is still in .../pqtest/i26/v/.nvolt; remove it first ... (nothing deleted)" exit 1; M2 `--force` + no tty: WARNING + "refusing to delete without confirmation: stdin is not a terminal; pass --yes (nothing deleted)" exit 1; M3 `y` -> "Aborted"/"aborted at the confirmation prompt: nothing deleted" exit 1, `yes` -> both files "Deleted", "This computer has no pqvolt identity any more ..."; machines/ empty; M4 "Nothing to forget: this computer holds no key material of machine i26b-wmIPiMV." exit 0). Confirmation prompts driven through the pty.
- 26.K1-K3 PASS (pty): rebind message as documented, `n` -> "Kept. Remove it later with: pqvolt machine forget --retired"; `forget --retired` deleted private_key.pem, `ls -ld` shows a directory, `shasum -c` OK, `run` prints A=1; full forget lists "Not touched: - key file: .../rsa-ossh your key file (referenced in place with --privkey): never touched", sealed seed, reference folder and machine-info deleted, shasum OK, file still there.

Findings (no product code changed):
1. `join` with a rejected push leaves the commit local: mac-se's first `join` ended "Error: failed to commit and push machine: failed to push: git push failed: exit status 1 ... ! [rejected] main -> main (fetch first)" (the PC pushed at the same time). Running `join` again says "Machine already registered in vault" and does not push; the machine stayed unpushed ("ahead 1") until the next `push` from that home pushed it. Other commands (grant) retried the push themselves and succeeded; `machine rm T1 T2` and `rotate` failed on races and rolled back ("failed to commit and push (local changes rolled back, nothing removed)", and for rotate "[remote rejected] main -> main (cannot lock ref 'refs/heads/main': is at 2c49055... but expected b899d97...)"); a plain retry worked.
2. `machine list` does not git-pull (lists a stale clone after other machines joined), unlike the doc's note that `machine ...` commands pull.
3. Passphrase homes: `join` never asks for the passphrase (key not needed), doc 1.4 comment "hidden prompt each" is not true for join.
4. Re-running 1.7 against a keychain item left by an earlier run needs the manual `security delete-generic-password` (expected fail-closed; mention in the doc for repeat runs).

Human list (Mac): none left except Item 29 fido2 touches, sections 5/6/9 (phones, signer) and anything with the YubiKey.

### 10.P PC worker run (2026-12-05, dev.352 CI build sha 7d3be341…, attested; VM: dev release Linux builds)

Item 24 on the PC (scratch stores, test PINs):
- **24.A.1 / B.1 / B.3:** pass. Login 0.15 s, "TPM-bound, PIN checked by TPM", wrong PIN gives CKR_PIN_INCORRECT, set-pin 2424→5757 (script mode) works. The `Get-Tpm` LockoutCount was not read (needs admin).
- **24.C.1:** pass. Wrong PIN: no migration, still "PIN in software". Right PIN: "Migrated … (same PIN)", deleted the backups, decrypt. rc1 on the migrated store fails. `--keep-backup` keeps it, and rc1 opens a copy of the backup.
- **24.C.2:** pass. Prompt mode, "Choose a new token PIN" → "(new PIN)"; the old PIN fails and the new one works.
- **24.C.3:** pass. `--rotate-pq`: warning, "Destroyed the previous post-quantum sealing key", git-history line, new pq fingerprint. Without the flag: the "was not rotated" note.
- **24.H.1:** pass. pin_mode none: the "bound to this machine" line, 2 runs + sealer tpm without a PIN.
- **24.D.1:** both YubiKey keys show "existed outside the token (imported)".
- **24.C.4 (real token):** NOT run. Held until the blockers are fixed, so the store is migrated once, on the final build.

Item 24 on the VM: **24.A.2 / B.5 / C.5:** pass (login 0.17 s, set-pin, rc1 store migrated).

Findings (details in pc-worker/tasks/full-test-pc.finding-1.txt / -2.txt):
1. **BLOCKER:** the Linux TPM sealer can't unseal in a new process (VM, both builds, any key, rc1 works).
2. **BLOCKER:** YubiKey P-256 (slot 95) enrolment: "no RSA private key found for id 18".
3. **Fail-open:** `join --pkcs11` creates a software identity after a failed PKCS#11 enrolment.
4. The fido2 dialog offers Android (phone) as well as Security key.

Smaller findings:
- a) "Running:" line uses the command as a format string (`%!G(MISSING)`).
- b) `run -c` uses sh on Windows.
- c) P-521 refusal leaves an empty store.
- d) Prompt mode without a console: "read PIN: The handle is invalid".
- e) `list -v` with an env PIN doesn't reveal the EC curve.
- f) The plan's `.nvolt-c-test` is the wrong home.
- g) 26.T4 leftover `.old` offer after rotation.

Not run on the PC:
- Y5, 24.E.1, 26.Y2 and Item 29 (blocked by finding 2);
- Y6 (optional, real 9D);
- 24.B.2 copy test;
- 24.F (no 9C key, one YubiKey);
- 24.G;
- section 7 reads (the granter rows by-tpm256/by-tpmrsa exist; by-yk was made by a software machine, now removed).
Test vault: the VM deploy key "rc2 full test VM (delete after test)" id 172215428 is to be deleted at cleanup.

### 10.M3 Mac sections 7 and 8, combined round (2026-12-05, binary tpm2/mac/pqvolt dev.393.g7d85b8a)

SHA256SUMS all OK. Test vault `vanlid/nvolt-test-vault`, scratch homes `~/.pq/m-*`, policy v1 throughout this part.

- 7.1/7.2: read, no action.
- 7.3 Mac granter rows PASS. by-mac: all 7 grantee pulls print `WHO=by-mac`; wraps: rsa2k/rsa3k/rsa4k `1 v1 -`, p256 `2 classical-v1 p256-ecdh`, p384 `... p384-ecdh`, p521 `... p521-ecdh`, ed (x25519) `2 classical-v1 x25519`. by-se: 7 pulls `WHO=by-se`, same wrap kinds (the SE machine itself holds `hybrid-v1 p256-ecdh`). Also in by-mac (not matrix columns): edpp x25519 classical, rsapp v1, ecpp p384-ecdh classical. Rows by-tpm256, by-tpmrsa, by-yk, by-vm, by-pixel, by-ipad: WAITING for the PC (granter-rows-ready.txt absent); phones are the user's.
- 8.1 PASS (rc1 binary v1.0.25.2-rc1 `nvolt-darwin-arm64`, hash OK, home `~/.pq/rc1`, mac-rc1-kY2bVRz, policy v1):
  - 8.1a `pull -p schemes -e by-mac` prints `WHO=by-mac`.
  - 8.1b `push -p schemes -e by-mac -k FROM_RC1=1` fails (exit 1) with, among others: "machine mac-ed-FpZIthQ previously had a v2 wrap but its pq block is missing; re-run `nvolt machine upgrade --force` or restore machines/mac-ed-FpZIthQ.json" (same for edpp, p256, p384, p521). Nothing written: `git status --short` empty, HEAD unchanged, `status -sb` = `## main...origin/main`. `sync -e by-mac` (run from ~/pqtest/keys): "Error: failed to unwrap master key: access denied to 'by-mac' environment: open .../keys/wrapped_keys/by-mac/mac-rc1-kY2bVRz.json: no such file or directory" (it looks at the old `keys/` layout of the rc1 clone, so it never got to wrapping; nothing written).
  - 8.1c rc1 `machine grant mac-spare-fteNc7r -p schemes -e by-mac`: "Error: cannot grant access: machine mac-spare-fteNc7r needs `nvolt machine upgrade` (x25519 key without a pq block)". Nothing written.
  - 8.1e `machine rm` of the rc1 machine: with `echo y` the prompt wants the full word (aborted, nothing removed; the "Master key rotated once" line printed before the prompt text is only the plan output); with `echo yes`: removed, by-mac rotated, 10 wraps rewritten, pull still `WHO=by-mac`. Leftover: rc1 binary dir `~/pqtest/rc1-m3`, home `~/.pq/rc1`.
#### 10.P.2 PC rerun on dev.368 (4003d05), test vault reset (2026-12-05 evening)

Blockers 1-3 are fixed:
- **1 (Linux TPM sealer):** the VM's Hyper-V vTPM is MSFT rev 1.16. tpm2-tools controls: response encryption on the policy session gives MISMATCH; a separate encrypt session gives MATCH. With the fix, the VM gives 0/20 on both Linux builds. On Windows: homes sealed by dev.352 give 0/60 (still readable), and a fresh home gives 0/60 plus lost-cache recovery.
- **2 (YubiKey P-256):** Y1 lists "EC P-256 id 24 (PIV slot 95)". Y2 is a classical join with no private_key.pem, with `classical-v1`/`p256-ecdh`. **24.E.1/Y4:** `machine upgrade` with no `--sealer` picks fido2, published, NVPQ2, hybrid-v1, 2 runs OK. **Y5:** "already registered … using that identity", "Recovered the pq seed … (sealer fido2)", no second machine, lost cache OK. **Y9:** PIV unchanged before and after.
- **3 (fail-open):** `id=%18` with `machine init` or `join --pkcs11` gives "no key with id 18 … its keys: id 03 (…9d) id 24 (…95)", exit 1, and no home is created.

Small findings, rechecked:
- T2c `list -v` shows "EC P-256".
- The "Running:" line is intact.
- T7b: P-521 refused, no home folder left.
- No-console prompt mode gives "stdin is not a terminal (set NVOLT_PKCS11_PIN …)".
- 24.C with `cmd /c`: 0/60.

Granter rows rebuilt after the reset: by-tpm256 (m-Gigabyte-Ir8cY11), by-tpmrsa (new RSA TPM m-Gigabyte-WZh43Fc, sealer tpm, 0/60) and by-yk (m-Gigabyte-d1weyF8, fido2: one touch per grant) are each 7/7.

**New finding 5 (Windows):**
- **Trigger:** a push rejected by a concurrent push. `machine upgrade` says "no vault was changed", but it wrote `machines/<id>.json` back with LF while Git for Windows checks out CRLF (`core.autocrlf=true`).
- **Effect:** every later command fails with "cannot pull: you have uncommitted changes".
- **Push retry:** pqvolt does not retry a non-fast-forward push.

**Finding 4 detail:** the WebAuthn options use only CROSS_PLATFORM attachment, which includes hybrid (phones). Suggested fix: per-credential transports USB|NFC on GetAssertion, the security-key hint on MakeCredential, and refusal of hybrid credentials.

#### 10.P.3 Finding 5 re-verify and Item 29 (dev.377 bb5358b on the PC; dev.370 on the Mac)

**Finding 5 (Git for Windows, autocrlf=true):** PASS.
- A fresh join clone has `core.autocrlf=false` and LF files.
- A live race (grant and push from two homes at once): both push cleanly.
- A forced push failure in an old clone leaves git clean and not ahead, and the upgrade restores the old seed.
- The "stuck clone heals" case could not be reproduced by hand, so it is inconclusive.

**Item 29:** 29.1a/b PASS on the Mac: the PC-sealed seed opened via libfido2, adopting m-Gigabyte-d1weyF8. The first try timed out on the touch, and nothing changed. 29.2a PASS: the rotation was sealed on the Mac, new pq `TQULi9…`. 29.2b PASS from a fresh PC home: the Mac-sealed seed opened via webauthn.dll, giving `hello-from-tpm`. 29.2c: PIV unchanged; the FIDO list needs admin, so it was not compared.

**Finding 7:** an existing PC home never takes over a pq rotation made on another computer. The local pq stays stale and the old `.sealed` is restored. The error calls the newer key "previous" and blames a TPM migration.

**Smaller:**
- One command asks for the FIDO2 PIN 3 times.
- `join` prints a new local ID before the vault check, and leaves it behind when adoption fails.
- Run from `$HOME`, `~/.nvolt` is taken as a project vault.
- `human-29.sh` has a wrong env and hid its prompts behind `| tail`.
- TPM wording in the rotation note for a fido2 machine.
- A grant prints "Access granted" before its push fails.
- 7.3 PC rows PASS (after the PC's granter-rows-ready note, vault pulled): by-tpm256, by-tpmrsa, by-vm, then by-yk last (pulled again right before; no owner wrap mid-change, no retry needed). All 28 pulls (7 grantees x 4 envs) print `WHO=<env>`. Wraps in every one: rsa2k/3k/4k `1 v1 -`; p256/p384/p521 `2 classical-v1 p*-ecdh`; ed `2 classical-v1 x25519`. Owners hold `hybrid-v1` (tpm256 p256-ecdh, tpmrsa rsa-oaep-sha256, yk p256-ecdh, vm p256-ecdh).
- 7.Ha PASS: 7 `machine upgrade --sealer software` (ed: "7 wrap(s) rewritten as v2", the other six "6 wrap(s) rewritten as v2"), each "upgraded: pq SHA256:... (sealer software)".
- 7.Hb PASS: all 6 envs x 7 grantees pull `WHO=<env>`; every wrap of the 7 grantees in by-mac/by-se/by-tpm256/by-tpmrsa/by-yk/by-vm is `2 hybrid-v1` (6 p256-ecdh, 6 p384-ecdh, 6 p521-ecdh, 18 rsa-oaep-sha256, 6 x25519). Still non-hybrid in by-mac: edpp/rsapp/ecpp (not upgraded at that point, expected).
- 7.Hc PASS: `by-mac-h` pushed, 6 grants ("Access granted"), the 6 pulls `WHO=by-mac-h`; all 7 wraps `hybrid-v1` (ed x25519, rsa* rsa-oaep-sha256, p* p*-ecdh).
- 7.Hd skipped (phones).
- 8.2a PASS: `vault policy --min-scheme hybrid` -> "Error: cannot set min_scheme hybrid: 5 machine(s) with access have no pq key; run `pqvolt machine upgrade` on each (or remove their access):" + m-Gigabyte-GTGOzHu (pctest/default), m-Gigabyte-uZwLzyt (pctest/default), mac-ecpp-WvbRvln, mac-edpp-R+YKHRr, mac-rsapp-0SDfsOG (schemes/by-mac). Differs from the doc's expected list: the doc did not foresee the two PC machines with pctest/default access (and the VM RSA machine is not listed).
- 8.2b PARTIAL / BLOCKED: upgraded edpp, rsapp, ecpp (`--sealer software`, "1 wrap(s) rewritten as v2" each; passphrase via env var). The command still refuses, now with 2 machines: m-Gigabyte-GTGOzHu and m-Gigabyte-uZwLzyt (pctest/default). They are PC machines and were not touched (upgrade needs the PC; removal is the PC owner's call). 8.2b success line, 8.2c, 8.2d, 8.2e NOT RUN. Policy never changed: final policy v1.
- 8.2 (continued after the PC removed its two test machines; clones re-pulled): 
  - 8.2b PASS: `vault policy --min-scheme hybrid` -> "Vault policy set to min_scheme hybrid" (no machine blocked).
  - 8.2c PASS: new ecdsa key `late`, `mac-late-BwceXT3` init + join OK. `echo y | pq m-ed machine grant mac-late-BwceXT3 -p schemes -e by-mac` -> "Error: cannot grant access: machine mac-late-BwceXT3 needs `pqvolt machine upgrade` (vault policy: hybrid)". `pq m-late push -p schemes -e by-mac -k X=1` -> "Error: no access to by-mac: the environment already exists but holds no wrap for this machine (mac-late-BwceXT3); ask a machine with access to grant you: ..."; clone HEAD unchanged, status clean, `## main...origin/main`.
  - 8.2d skipped (phones).
  - 8.2e DONE: policy set back to v1 (`vault policy --min-scheme v1`), reads `min_scheme: v1`. FINAL POLICY: v1. Left behind: home `~/.pq/m-late`, key `~/pqtest/keys/late(.pub)`, machine mac-late-BwceXT3 registered in the vault (no access).

### 10.C Cleanup

- [ ] Test vault: remove the test machines you no longer need (`pqvolt machine rm …` from a machine with access),
  or reset the repo to README.md only. Revoke the fine-grained test tokens on GitHub.
- [ ] Item 26 on the full-test machines (needs the item 26 build; after the vault step above). Per scratch home,
  forget its identity, so no test key stays in a TPM store, the keychain or the Secure Enclave:
  - Mac: `for h in m-se m-kc m-spare m-t1 m-t2 m-t3 m-ed m-rsa2k m-rsa3k m-rsa4k m-p256 m-p384 m-p521 m-edpp m-rsapp m-ecpp; do
    id=$(jq -r .id ~/.pq/$h/machines/machine-info.json 2>/dev/null) && NVOLT_CONFIG=~/.pq/$h ~/pqtest/i26/pqvolt machine forget "$id"; done`
    (type `yes` per home). mac-se: keychain item, SE key, sealed seed, machine-info deleted; mac-kc: keychain item;
    the SSH-key homes: "never touched" for `~/pqtest/keys/*` (check `shasum` of a few before/after).
    Then `security dump-keychain ~/Library/Keychains/login.keychain-db | grep -c '"svce"<blob>="nvolt-pq"'` -> 0
    (unless your real identity uses the keychain sealer). This replaces the manual `security
    delete-generic-password -s nvolt-pq -a <id>` step.
  - PC: `.pq-p256`, `.pq-p384`, `.pq-fresh` (TPM: "✓ Destroyed key pair id … on token "wolfPKCS11"" and the seal
    keys), `.pq-yk`, `.pq-yk2`, `.pq-yk9d` (YubiKey: "untouched (PIV/YubiKey)"; afterwards `ykman piv info` equals
    `yk-before.txt` and 9D is unchanged), `.pq-i26*`. Not `.nvolt-c-test` until you are done with rc1 comparisons.
  - VM: `~/.pq-vm`, `~/.pq-vm-rsa`, `~/.pq-vm-emb` (vTPM objects destroyed). WSL: `~/pqtest/home-*` (file keys).
  - A refusal "still in …/orgs/…" means that home's clone still lists the machine: `git -C <clone> pull` (named in
    the refusal); if the test repo was reset by force-push the clone cannot fast-forward: pass `--force` (the
    warning names the clone) or delete the home after checking its TPM objects with `pkcs11 list`.
  - Each home's `pkcs11.backup-*` folders are listed under "Not touched": delete them with the home.
- [ ] Delete scratch homes: Mac `~/.pq`, `~/pqtest`; PC `.pq-*` (keep `.nvolt-c-test` and the manual token copy
  until you are done with rc1 comparisons); WSL `~/pqtest`; VM `~/.pq-vm*`.
- [ ] Phones: keep pqvolt installed (it is the rc2 app); delete it only if you want to start over.

#### 10.P.4 Combined round, PC part (dev.393 v1.0.25.2-dev.393.g7d85b8a, attested; Windows 10.0.26300, webauthn.dll API 9)

| Check | Result |
|---|---|
| WebAuthn API version | 9 (v8 options + security-key hint path) |
| Finding 7: existing home .pqr-yk2 (old .sealed present) adopts the Mac rotation | PASS: "The vault has a newer post-quantum key … Verified it with this machine's fido2 sealer and took it over (it replaces OJN08…)"; local pq = vault pq TQULi9…; .sealed == vault blob; no .prev; secret decrypted |
| Dialogs, adoption pull | 2 (verify unseal + the unwrap), security key only, no phone/Hello |
| Dialogs, run | 1, security key only (before and after rotation) |
| Dialogs, `machine upgrade --rotate-pq` | 3 (was 4), security key only; no "different outputs", no NTE_INVALID_PARAMETER; new pq eJzRC5…, 2 wraps rewritten |
| Phone at MakeCredential | never offered, so the refusal path could not be triggered (not needed) |
| UX3-a on Windows | `set-fido2-pin same` refused ("not available on Windows: the Windows Security dialog asks for the FIDO2 PIN…"); status "FIDO2 PIN: asked by Windows (Windows Security dialog)" |
| Join naming / home .nvolt (WSL, fresh software machine m-Gigabyte-GTGOzHu, `cd ~ && pull -p pctest -e default`) | PASS: no "(local)" vault, secrets decrypted, no ~/.nvolt/.nvolt |
| Failed adoption leaves nothing | not run on the PC (no easy way to force it here; covered by the Mac part) |
| Granter rows | by-tpm256, by-tpmrsa, by-yk (owner pq rotated in this round), by-vm (new: VM m-tpm-linux-ujnCoYh, dev.393, 7/7) |
| PIV | unchanged against the snapshot |

Note: by-yk's owner rotated pq in this round, so the Mac's 7.x/8.x reads of by-yk see the rotated key (eJzRC5…).
