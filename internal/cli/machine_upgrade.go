package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

const sealerAuto = "auto"

var machineUpgradeSealer string
var machineUpgradeForce bool

// machineUpgradeRepublish is --republish-pq: a vault that lists an older pq
// key for this machine (rotated elsewhere, e.g. by the TPM token migration)
// gets the current key; own wraps under the old key are skipped (re-grant).
var machineUpgradeRepublish bool

// machineUpgradePublish is --publish-sealed: "" (default: publish for the
// fido2 sealer, or when this machine's sealed seed is already published),
// "true" or "false".
var machineUpgradePublish string

var machineUpgradeCmd = &cobra.Command{
	Use:   "upgrade",
	Short: "Give this machine a post-quantum (ML-KEM-768) key",
	Long: `Create an ML-KEM-768 key for this machine, seal its seed on this device
(~/.nvolt/pq/<machine-id>.sealed), publish the public key as the "pq" block of
machines/<id>.json in every vault this machine belongs to, and rewrap this
machine's own master-key wraps as v2 (hybrid).

Vaults: every org vault under ~/.nvolt/orgs/<org>/<repo> that lists this
machine, plus the project vault (.nvolt) in the current directory. Project
vaults in other directories are not seen: run it there too (until then,
push/grant/sync/rotate in such a vault refuse to write).

Running it again is a no-op. If an earlier run was interrupted, the next run
reuses the sealed seed it left behind; it never creates a second key, which
would orphan existing v2 wraps. --force creates a new key anyway (when the
sealed seed is lost or unreadable); v2 wraps this machine can no longer open
must then be granted again by another machine. While a --force run has not
reached every vault, the replaced seed is kept in <id>.sealed.prev and a
plain re-run finishes the switch. If a --force run reaches no vault, the old
seed is put back and the new one is kept in <id>.sealed.new.

RSA machines, EC PKCS#11 token machines and SSH key-file machines (any key
type) are upgraded. A Secure Enclave (p256) machine gets its
ML-KEM key from 'pqvolt machine init'; if its login-keychain seed is lost,
--force cannot replace it: re-initialise the machine and have it granted again.

Sealers (--sealer):
  auto      keychain on macOS with a Secure Enclave key, tpm for a PKCS#11
            wolfPKCS11/TPM module, fido2 for OpenSC (YubiKey), else software;
            a token that cannot hold AES-GCM keys (PIV/OpenPGP cards) gets
            fido2 (Windows; macOS/Linux: libfido2 installed, run in a
            terminal, one FIDO2 key with a PIN inserted) or, with an
            SSH key file, software (one line says so)
  software  AES-256-GCM keyed from ~/.nvolt/private_key.pem (software-key
            machines only); for a machine whose key is an SSH key file
            (machine init --privkey), keyed from that key (not the file's
            bytes, so a passphrase change keeps the seed)
  keychain  macOS login keychain
  tpm       TPM via the machine's PKCS#11 TPM token (AES-GCM, key never
            leaves the TPM; Windows/Linux builds with PKCS#11)
  fido2     YubiKey FIDO2 hmac-secret (WebAuthn PRF): Windows WebAuthn, or
            libfido2 on macOS/Linux (brew install libfido2 / apt install
            libfido2-1); a seed sealed on one OS opens on the others.
            Windows: WebAuthn also when elevated; direct libfido2 only
            with NVOLT_FIDO2_DIRECT=1 AND an elevated process (set
            LIBFIDO2_PATH to fido2.dll); the opt-in alone is refused.
            With libfido2 and a YubiKey PIV key, the first FIDO2 PIN
            prompt asks once whether the FIDO2 PIN equals the PIV PIN
            (default no); see 'pqvolt machine set-fido2-pin'

If no hardware sealer works: software-key machines can use --sealer software.
A PKCS#11 machine (TPM or YubiKey PIV) has no ~/.nvolt/private_key.pem, so
the software sealer is not an option for it, and there is no TPM fallback
yet (TPM2 seal is not built): such a machine stays v1 (keep the
vault policy at v1), or use a YubiKey (--sealer fido2) or another machine.

Sealed seed in the vault (--publish-sealed):
  The SEALED seed (never the seed) can be published as pq.sealed_seed in
  machines/<id>.json, bound to the machine ID and pq key fingerprint, so the
  same hardware works on another computer (or after losing ~/.nvolt): join
  with the same key finds this machine and unseals the vault copy.
  Default: on for fido2 (YubiKey) and for a machine already published; off
  for tpm (the TPM key never leaves that TPM: useful only to recover a lost
  ~/.nvolt on the same PC) and software (protected by the key file only).
  Not available for keychain (the seed stays in the login keychain).
  --publish-sealed=false removes a published copy.

Rotating the key (--rotate-pq, global flag): a new ML-KEM key like
--force, but the current seed must open (this machine's own v2 wraps are
rewrapped with it), and for the tpm sealer the token also gets a new
sealing key; the old one is destroyed once every vault has the new key.
This is the rotation the TPM token migration (rc2) offers. Vaults outside
./.nvolt and ~/.nvolt/orgs keep the old key: this machine needs a re-grant
there. Old wraps in vault git history still open with the old key.

Examples:
  pqvolt machine upgrade
  pqvolt machine upgrade --rotate-pq
  pqvolt machine upgrade --sealer software   # software-key machines only
  pqvolt machine upgrade --publish-sealed    # also publish a tpm/software sealed seed`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		// A TPM token store migrated during this command does not start a
		// nested rotation (the global --rotate-pq rotates here instead).
		rotationRunning = true
		defer func() { rotationRunning = false }()
		if rotatePQWanted() {
			mi, err := vault.LoadMachineInfo()
			if err != nil {
				return fmt.Errorf("failed to load machine info: %w", err)
			}
			if mi.PQ == nil {
				return errors.New("--rotate-pq: this machine has no post-quantum key yet; run 'pqvolt machine upgrade' first")
			}
			ui.Warning("%s", rotationWarning(mi.ID))
			if err := rotatePQKey(mi); err != nil {
				return err
			}
			sealer := ""
			if mi.KeySource != nil {
				sealer = mi.KeySource.PQSealer
			}
			ui.Info("%s", historyLimit(sealer))
			offerForget(mi.ID, true, mi.KeySource.PinMode) // rc2 item 26: leftovers of an unfinished rotation
			return nil
		}
		return runMachineUpgrade(machineUpgradeSealer, machineUpgradeForce)
	},
}

// autoSealer picks the sealer for --sealer auto from the machine's key source
// and what the token and the OS can do (keyprovider.ChooseAutoSealer, rc2
// item 24 E); note is the one-line message when it fell back.
func autoSealer(src *types.KeySource) (name, note string, err error) {
	return keyprovider.ChooseAutoSealer(src, sealerCaps(src))
}

// tokenSealFallback test-seals a throwaway seed with the token sealer s. If
// the token cannot do it (keyprovider.IsTokenSealUnsupported) it returns the
// fallback sealer and its one-line note; "" when s works; an error when s
// fails otherwise or no fallback exists.
func tokenSealFallback(src *types.KeySource, s seal.Sealer) (name, note string, err error) {
	probe := make([]byte, 32)
	if _, err := rand.Read(probe); err != nil {
		return "", "", err
	}
	_, serr := s.Seal(probe)
	clear(probe)
	if serr == nil {
		return "", "", nil
	}
	if !keyprovider.IsTokenSealUnsupported(serr) {
		return "", "", fmt.Errorf("pq sealer %q: %w", keyprovider.SealerTPM, serr)
	}
	caps := sealerCaps(src)
	caps.TokenAESGCM = func() keyprovider.Tri { return keyprovider.TriNo }
	name, note, err = keyprovider.ChooseAutoSealer(src, caps)
	if err != nil {
		return "", "", fmt.Errorf("%w (%v)", err, serr)
	}
	if name == keyprovider.SealerTPM {
		return "", "", serr
	}
	return name, note, nil
}

// sealerCaps builds the capabilities for the auto choice; a variable so tests
// can stand in a token without AES-GCM.
var sealerCaps = func(src *types.KeySource) keyprovider.SealerCaps {
	caps := keyprovider.DefaultSealerCaps(src)
	caps.TokenAESGCM = keyprovider.TokenAESGCMProbe(src)
	return caps
}

// sealerFor builds a pq sealer (keyprovider.SealerFor); a variable so tests
// can stand in a sealer that fails like a locked keychain.
var sealerFor = keyprovider.SealerFor

// upgradeSealers builds each sealer at most once per run and closes them all
// at the end, so a token-backed sealer (tpm) opens its PKCS#11 session and
// asks for the PIN once, however many sealed files the run reads and writes;
// the RSA decrypter loaded later shares that session.
type upgradeSealers struct {
	machineID string
	src       types.KeySource // the machine's key source; PQSealer is set per name
	built     map[string]seal.Sealer
}

func (u *upgradeSealers) get(name string) (seal.Sealer, error) {
	if s, ok := u.built[name]; ok {
		return s, nil
	}
	src := u.src
	src.PQSealer = name
	s, err := sealerFor(u.machineID, &src)
	if err != nil {
		return nil, err
	}
	if u.built == nil {
		u.built = map[string]seal.Sealer{}
	}
	u.built[name] = s
	return s, nil
}

func (u *upgradeSealers) close() {
	for _, s := range u.built {
		keyprovider.CloseSealer(s)
	}
	u.built = nil
}

// sourcePKCS11 mirrors keyprovider's key_source.source value for tokens.
const sourcePKCS11 = "pkcs11"

// upgradeVault is one vault this machine belongs to.
type upgradeVault struct {
	vaultPath string
	repoPath  string // git repo root, org vaults only
	global    bool
	projects  []string // "" for a project (.nvolt) vault
}

func (u upgradeVault) machinesPaths() *vault.Paths { return vault.GetVaultPaths(u.vaultPath, "") }

func (u upgradeVault) name() string {
	if u.global {
		return u.repoPath
	}
	return u.vaultPath
}

// rewrapJob is one of this machine's wraps to rewrite as v2.
type rewrapJob struct {
	paths     *vault.Paths
	env       string
	masterKey []byte
	grantedBy string
	project   string // signed vaults: the job's project ("" for a project vault)
}

// candidateVaults lists the project vault in the cwd (if any) and every org
// vault under ~/.nvolt/orgs/<org>/<repo> (a repo with machines/ at its root).
// A vault that holds a symbolic link is refused (vault.CheckVaultLinks).
func candidateVaults() ([]upgradeVault, error) {
	out, err := candidateVaultsUnchecked()
	if err != nil {
		return nil, err
	}
	for _, v := range out {
		if err := vault.CheckVaultLinks(v.vaultPath); err != nil {
			return nil, fmt.Errorf("%s: %w", v.vaultPath, err)
		}
	}
	return out, nil
}

// candidateVaultsUnchecked is candidateVaults without the link check, for
// `vault accept-rewrite` only: it reads no vault file, and its reset to the
// (checked) remote tree is how a clone gets rid of a link.
func candidateVaultsUnchecked() ([]upgradeVault, error) {
	var out []upgradeVault
	if local, ok := vault.FindLocalVault(); ok {
		out = append(out, upgradeVault{vaultPath: local, projects: []string{""}})
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	orgs, _ := vault.ListDirs(hp.Orgs) // no orgs dir: no org vaults
	sort.Strings(orgs)
	for _, org := range orgs {
		repos, _ := vault.ListDirs(org)
		sort.Strings(repos)
		for _, repo := range repos {
			if vault.FileExists(filepath.Join(repo, vault.MachinesDir)) {
				out = append(out, upgradeVault{vaultPath: repo, repoPath: repo, global: true})
			}
		}
	}
	return out, nil
}

// orgProjects lists the project dirs of an org vault (dirs with wrapped_keys/).
func orgProjects(repo string) []string {
	dirs, _ := vault.ListDirs(repo)
	var out []string
	for _, d := range dirs {
		name := filepath.Base(d)
		if strings.HasPrefix(name, ".") || name == vault.MachinesDir {
			continue
		}
		if vault.FileExists(filepath.Join(d, vault.WrappedKeysDir)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// sealedState is what this device already holds for the machine's PQ key.
type sealedState struct {
	seed       []byte // unsealed seed of an existing, readable sealed file
	sealerName string // sealer that wrote the existing file
	blob       []byte // existing file content (restored if a --force run fails)
	exists     bool
	unsealErr  error
}

// readSealedState reads the sealed blob at p and unseals it with the sealer
// named in its header. A bound blob must be bound to this machine (its pq
// fingerprint is checked against the unsealed seed).
func readSealedState(sealers *upgradeSealers, p string) (*sealedState, error) {
	blob, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &sealedState{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	st := &sealedState{blob: blob, exists: true}
	name, err := seal.BlobSealerName(blob)
	if err != nil {
		st.unsealErr = err
		return st, nil
	}
	st.sealerName = name
	s, err := sealers.get(name)
	if err != nil {
		st.unsealErr = err
		return st, nil
	}
	var want *seal.Binding
	if seal.IsBound(blob) {
		_, b, _, _, err := seal.DecodeBoundBlob(blob)
		if err != nil {
			st.unsealErr = err
			return st, nil
		}
		if b.MachineID != sealers.machineID {
			st.unsealErr = fmt.Errorf("sealed seed belongs to machine %q, not %q", b.MachineID, sealers.machineID)
			return st, nil
		}
		want = &b
	}
	st.seed, st.unsealErr = seal.UnsealSeedAny(s, blob, want)
	return st, nil
}

func runMachineUpgrade(sealerFlag string, force bool) error {
	return runMachineUpgradeOpts(sealerFlag, force, false)
}

// runMachineUpgradeOpts is `machine upgrade`; homeOnly also accepts a
// machine that is in no vault yet (signed init/join, release 1.0.25.3): the
// key is then sealed and recorded in machine-info.json only.
func runMachineUpgradeOpts(sealerFlag string, force, homeOnly bool) error {
	initialized, err := vault.IsMachineInitialized()
	if err != nil {
		return err
	}
	if !initialized {
		return errors.New("this machine has no pqvolt identity yet; run 'pqvolt init' first")
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return err
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}
	// A Secure Enclave machine gets its ML-KEM key from `machine init` (seed
	// in the keychain). Every other machine is upgraded here with the RSA
	// sealer rules: EC token keys (item 20F) and SSH key-file machines of any
	// key type (software sealer keyed from the key file) included.
	if mi.KeySource != nil && mi.KeySource.Source == types.KeySourceSecureEnclave {
		if mi.PQ != nil {
			return fmt.Errorf("machine %s is a %s machine that already has its ML-KEM key (created by `pqvolt machine init`); nothing to upgrade", mi.ID, mi.KeyType)
		}
		return fmt.Errorf("machine upgrade for Secure Enclave machines is not supported by this build")
	}
	src := types.KeySource{Source: "software"}
	if mi.KeySource != nil {
		src = *mi.KeySource
	}

	ui.Step("%s", fmt.Sprintf("Upgrading machine %s to a hybrid (ML-KEM-768) key", ui.Cyan(mi.ID)))

	// --- what is already on this device ---
	sealedPath, err := keyprovider.SealedPath(mi.ID)
	if err != nil {
		return err
	}
	// <id>.sealed.prev holds the seed a --force run replaced, until every
	// vault has switched to the new key (vaults that failed still list the
	// old key and hold v2 wraps under it).
	prevPath := sealedPath + ".prev"
	sealers := &upgradeSealers{machineID: mi.ID, src: src}
	defer sealers.close()
	st, err := readSealedState(sealers, sealedPath)
	if err != nil {
		return err
	}
	// Local cache missing or unusable but a sealed seed is published (in
	// machine-info.json or a vault): recover it (keyprovider.UnsealSeed
	// rewrites the cache), then read the cache again.
	if (st.seed == nil) && !force && src.PQSealer != "" && mi.PQ != nil {
		if seed, rerr := keyprovider.UnsealSeed(mi.ID, &src); rerr == nil {
			clear(seed)
			if st, err = readSealedState(sealers, sealedPath); err != nil {
				return err
			}
			if st.seed != nil {
				ui.Info("%s", "Recovered the sealed pq seed from its published copy")
			}
		}
	}
	defer func() { clear(st.seed) }()
	prev, err := readSealedState(sealers, prevPath)
	if err != nil {
		return err
	}
	defer func() { clear(prev.seed) }()
	if force && prev.exists {
		return fmt.Errorf("an earlier 'machine upgrade --force' is not finished (%s exists)\nRun 'pqvolt machine upgrade' without --force to finish it, or delete %s if the old key is no longer needed", prevPath, prevPath)
	}
	// <id>.sealed.new holds the seed of a --force run that published nothing
	// (as far as this client could tell). Never overwrite it with another one.
	newPath := sealedPath + ".new"
	if force && vault.FileExists(newPath) {
		return fmt.Errorf("an earlier 'machine upgrade --force' failed and kept its new seed in %s\nIf no vault lists that key (check the pq fingerprint in machines/%s.json), delete %s and retry; if one does, move it to %s and run 'pqvolt machine upgrade'", newPath, mi.ID, newPath, sealedPath)
	}

	sealerName := sealerFlag
	if sealerName == "" {
		sealerName = sealerAuto
	}
	autoChosen := false
	if sealerName == sealerAuto {
		if st.seed != nil && !force {
			sealerName = st.sealerName // keep the sealer of the existing key
		} else {
			var note string
			if sealerName, note, err = autoSealer(&src); err != nil {
				return err
			}
			autoChosen = true
			if note != "" {
				ui.Info("%s", note)
			}
		}
	}
	if n := pinNoneNotice(&src); n != "" {
		ui.Info("%s", n)
	}
	if st.seed != nil && !force && sealerName != st.sealerName {
		return fmt.Errorf("this machine's pq seed is already sealed with %q; switching to %q is not supported (use --force for a new key)", st.sealerName, sealerName)
	}
	newSrc := src
	newSrc.PQSealer = sealerName
	sealer, err := sealers.get(sealerName)
	if err != nil {
		return fmt.Errorf("pq sealer %q: %w", sealerName, err)
	}
	if autoChosen && sealerName == keyprovider.SealerTPM {
		// rc2 item 24 E: a token that advertises (or does not say) AES-GCM
		// but cannot actually make the sealing key or seal: try once now,
		// before any vault is touched, and fall back like a token without it.
		if fb, note, ferr := tokenSealFallback(&src, sealer); ferr != nil {
			return ferr
		} else if fb != "" {
			ui.Info("%s", note)
			sealerName = fb
			newSrc.PQSealer = fb
			if sealer, err = sealers.get(fb); err != nil {
				return fmt.Errorf("pq sealer %q: %w", fb, err)
			}
		}
	}

	// --- vaults this machine belongs to (pull org vaults first) ---
	cands, err := candidateVaults()
	if err != nil {
		return err
	}
	var vaults []upgradeVault
	for _, v := range cands {
		if v.global {
			ui.Step("%s", fmt.Sprintf("Pulling %s", ui.Gray(v.repoPath)))
			if err := git.SafePull(v.repoPath); err != nil {
				return fmt.Errorf("failed to pull %s: %w", v.repoPath, err)
			}
			v.projects = orgProjects(v.vaultPath)
		} else if err := checkProjectHistory(v.vaultPath); err != nil {
			return fmt.Errorf("%s: %w", v.vaultPath, err)
		}
		if vault.FileExists(v.machinesPaths().GetMachineInfoPath(mi.ID)) {
			vaults = append(vaults, v)
		}
	}
	if len(vaults) == 0 && !homeOnly {
		return fmt.Errorf("machine %s is not in any vault (looked in ./.nvolt and %s)", mi.ID, hp.Orgs)
	}

	// Has any vault (or machine-info.json) already got a pq key for us?
	published := map[string]string{} // vault -> published pq public key
	publishedPQ := map[string]*types.PQInfo{}
	sealedPublished := mi.PQ != nil && mi.PQ.SealedSeed != nil
	for _, v := range vaults {
		m, err := findVaultMachine(v.machinesPaths(), mi.ID)
		if err != nil {
			return err
		}
		if m.PQ != nil {
			published[v.name()] = m.PQ.PublicKey
			publishedPQ[v.name()] = m.PQ
			sealedPublished = sealedPublished || m.PQ.SealedSeed != nil
		}
	}
	// Publish the sealed seed? (item 20G)
	publish := sealerName == keyprovider.SealerFIDO2 || sealedPublished
	switch machineUpgradePublish {
	case "true":
		publish = true
	case "false":
		publish = false
	}
	if publish && sealerName == keyprovider.SealerKeychain {
		return errors.New("--publish-sealed: the keychain sealer keeps the seed in the login keychain (not exportable), so it cannot be published")
	}

	// --- choose the seed: reuse, refuse, or generate ---
	var seed []byte
	// pqByFP holds every PQ key that may open this machine's existing v2
	// wraps, by public key fingerprint: the current seed, the seed a --force
	// run replaced (.prev) and, under --force, the seed being replaced.
	pqByFP := map[string]hybrid.PQKey{}
	prevPub := ""
	addPQ := func(sd []byte) string {
		k, ek, err := hybrid.NewMLKEMKeyFromSeed(sd)
		if err != nil {
			return ""
		}
		pqByFP[hybrid.Fingerprint(ek)] = k
		return base64.StdEncoding.EncodeToString(ek)
	}
	if prev.seed != nil {
		prevPub = addPQ(prev.seed)
	}
	newKey := false
	switch {
	case st.seed != nil:
		addPQ(st.seed)
		if force {
			newKey = true
		} else {
			seed = st.seed
		}
	case st.exists && !force:
		return fmt.Errorf("cannot open this machine's sealed pq seed %s: %w\nRestore it, or run 'pqvolt machine upgrade --force' for a new key (another machine must then re-grant your v2 environments)", sealedPath, st.unsealErr)
	case !force && (len(published) > 0 || mi.PQ != nil || src.PQSealer != ""):
		return fmt.Errorf("this machine's pq key is published but its sealed seed %s is missing\nRestore it, or run 'pqvolt machine upgrade --force' for a new key (another machine must then re-grant your v2 environments)", sealedPath)
	default:
		newKey = true
	}
	if newKey {
		if seed, err = hybrid.GenerateMLKEMSeed(); err != nil {
			return err
		}
		defer clear(seed)
	}
	pqKey, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return err
	}
	pqByFP[hybrid.Fingerprint(ek)] = pqKey
	pqInfo := &types.PQInfo{
		Alg:         model.AlgMLKEM,
		PublicKey:   base64.StdEncoding.EncodeToString(ek),
		Fingerprint: hybrid.Fingerprint(ek),
		Sealer:      sealerName,
	}
	pqInfo.Replaces = replacedKeys(mi.PQ, pqInfo.Fingerprint, newKey)
	// --republish-pq: home's machine-info lists the current key (it matches
	// the sealed seed); a vault that lists one of the keys it REPLACED is
	// behind and gets the current key. Any other key is refused (review 5:
	// a newer key from another computer with this identity, or a restored
	// ~/.nvolt, must never be overwritten).
	republish := machineUpgradeRepublish && !force && mi.PQ != nil && mi.PQ.Fingerprint == pqInfo.Fingerprint
	if republish {
		for name, pq := range publishedPQ {
			if pq.Fingerprint != pqInfo.Fingerprint && !pqInfo.ReplacesKey(pq.Fingerprint) {
				return fmt.Errorf("--republish-pq: vault %s lists pq key %s for this machine, which is not a key this machine replaced "+
					"(current %s, replaced: %s); refusing to overwrite it (a newer key from another computer with this machine's identity, "+
					"or a restored ~/.nvolt?). Nothing was changed", name, pq.Fingerprint, pqInfo.Fingerprint, strings.Join(pqInfo.Replaces, ", "))
			}
		}
	}
	if !force && !republish {
		for name, pub := range published {
			if pub != pqInfo.PublicKey && (prevPub == "" || pub != prevPub) {
				hint := ""
				if vault.FileExists(newPath) {
					hint = fmt.Sprintf(" (%s, kept by a failed --force run, may be it)", newPath)
				}
				return fmt.Errorf("vault %s lists a different pq key for this machine than the sealed seed %s\nRestore the matching seed%s, or run 'pqvolt machine upgrade --force'; "+
					"if this machine's key was rotated (TPM token migration, --rotate-pq) and that vault was not updated, run 'pqvolt machine upgrade --republish-pq' there", name, sealedPath, hint)
			}
		}
	}

	var closeDec func() error
	// --- preflight: open every own wrap that is not yet v2 under this key ---
	// The classical key is loaded only when a wrap needs opening, so a no-op
	// run never asks for a token PIN.
	var ck hybrid.ClassicalKey
	defer func() {
		if closeDec != nil {
			_ = closeDec()
		}
	}()
	classical := func() (hybrid.ClassicalKey, error) {
		if ck == nil {
			k, c, err := loadClassicalKey()
			if err != nil {
				return nil, fmt.Errorf("failed to load machine key: %w", err)
			}
			closeDec, ck = c, k
		}
		return ck, nil
	}

	jobs := map[string][]rewrapJob{}
	defer func() {
		for _, js := range jobs {
			for _, j := range js {
				crypto.ZeroBytes(j.masterKey)
			}
		}
	}()
	var skipped []string
	pending := 0
	signedCtxs := map[string]*signedCtx{} // signed vaults by name
	defer func() {
		for _, sc := range signedCtxs {
			sc.close()
		}
	}()
	for _, v := range vaults {
		sc, err := openSigned(v.vaultPath, "")
		if err != nil {
			return fmt.Errorf("%s: %w", v.name(), err)
		}
		if sc != nil {
			signedCtxs[v.name()] = sc
		}
		for _, project := range v.projects {
			paths := vault.GetVaultPaths(v.vaultPath, project)
			envDirs, _ := vault.ListDirs(paths.WrappedKeys)
			sort.Strings(envDirs)
			for _, envDir := range envDirs {
				env := filepath.Base(envDir)
				wp := paths.GetWrappedKeyPath(env, mi.ID)
				data, err := os.ReadFile(wp)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return fmt.Errorf("read %s: %w", wp, err)
				}
				if sc != nil {
					// Signed vault: a verified version-3 wrap, opened
					// through the signed vault with the key it names.
					fp := wrapPQFingerprint(data)
					if fp == pqInfo.Fingerprint {
						continue
					}
					k, err := classical()
					if err != nil {
						return err
					}
					psc, err := sc.forProject(project)
					if err != nil {
						return err
					}
					mk, err := psc.sv.Unwrap(env, mi.ID, k, pqByFP[fp])
					if err != nil {
						if force || republish {
							skipped = append(skipped, wp)
							continue
						}
						return fmt.Errorf("cannot open own wrap %s: %w", wp, err)
					}
					jobs[v.name()] = append(jobs[v.name()], rewrapJob{paths: paths, env: env, masterKey: mk, grantedBy: mi.ID, project: project})
					pending++
					continue
				}
				w1, w2, err := model.ParseWrapped(data)
				if err != nil {
					return fmt.Errorf("%s: %w", wp, err)
				}
				grantedBy := mi.ID
				if w1 != nil {
					grantedBy = w1.GrantedBy
				} else {
					grantedBy = w2.GrantedBy
					if w2.PQ.PublicKeyFingerprint == pqInfo.Fingerprint {
						continue // already v2 under this key
					}
				}
				k, err := classical()
				if err != nil {
					return err
				}
				var pqk hybrid.PQKey // nil for v1 wraps
				if w2 != nil {
					pqk = pqByFP[w2.PQ.PublicKeyFingerprint]
				}
				mk, err := vault.CoreVault(paths).UnwrapForUpgrade(env, mi.ID, k, pqk)
				if err != nil {
					if force || republish {
						skipped = append(skipped, wp)
						continue
					}
					return fmt.Errorf("cannot open own wrap %s: %w", wp, err)
				}
				jobs[v.name()] = append(jobs[v.name()], rewrapJob{paths: paths, env: env, masterKey: mk, grantedBy: grantedBy})
				pending++
			}
		}
	}

	// Signed vaults (release 1.0.25.3): the signing key stays; its seed is
	// wrapped again to the new keys (members.RewrapSigningSeed), opened
	// with the key it was wrapped for. A lost seed (--force) cannot be
	// recovered: signed vaults keep the machine file and say how to
	// re-admit the machine.
	newSigning, signKey, signingLost, err := upgradeSigning(mi, pqInfo, pqByFP, classical)
	if err != nil {
		return err
	}
	if signKey != nil {
		defer signKey.Wipe()
	}

	// The local blob must be a bound (NVPQ2) blob when publishing: an
	// existing unbound one is re-sealed (same seed).
	binding := seal.Binding{MachineID: mi.ID, PQFingerprint: pqInfo.Fingerprint}
	reseal := newKey || !st.exists || (publish && !seal.IsBound(st.blob))
	if !reseal && publish {
		if pqInfo.SealedSeed, err = keyprovider.PublishedSealedSeed(st.blob); err != nil {
			return err
		}
	}

	homeDone := !newKey && pqSame(mi.PQ, pqInfo) && src.PQSealer == sealerName
	allPublished := true
	for _, v := range vaults {
		allPublished = allPublished && pqSame(publishedPQ[v.name()], pqInfo)
	}
	if !reseal && st.exists && homeDone && allPublished && pending == 0 {
		if prev.exists {
			_ = os.Remove(prevPath) // every vault is on the new key
			retireOldSealKey(&newSrc, mi.ID)
		}
		ui.Success("%s", fmt.Sprintf("Machine %s is already upgraded (pq %s, sealer %s); nothing to do", mi.ID, pqInfo.Fingerprint, sealerName))
		return nil
	}

	// --- seal first, so the seed is on disk before any vault references it ---
	var newBlob []byte
	if reseal {
		var blob []byte
		if publish {
			blob, err = seal.SealSeedBound(sealer, seed, binding)
		} else {
			blob, err = seal.SealSeed(sealer, seed)
		}
		if err != nil {
			return fmt.Errorf("seal pq seed: %w", err)
		}
		if back, err := seal.UnsealSeedAny(sealer, blob, &binding); err != nil || !bytes.Equal(back, seed) {
			if err == nil {
				err = errors.New("seed mismatch")
			}
			return fmt.Errorf("sealer %q did not round-trip the seed: %w", sealerName, err)
		}
		if newKey && st.exists {
			if err := seal.WriteSealed(prevPath, st.blob); err != nil {
				return fmt.Errorf("keep old seed in %s: %w", prevPath, err)
			}
		}
		if err := seal.WriteSealed(sealedPath, blob); err != nil {
			return fmt.Errorf("write %s: %w", sealedPath, err)
		}
		newBlob = blob
		if publish {
			if pqInfo.SealedSeed, err = keyprovider.PublishedSealedSeed(blob); err != nil {
				return err
			}
		}
	}
	// undoForce puts back the seed a --force run replaced when no vault took
	// the new key, keeping the new seed in <id>.sealed.new: should a push have
	// landed remotely despite a client-side error, that seed opens the wraps
	// it published. A newly sealed seed that replaced nothing stays in place
	// (the next run reuses it). It returns a note for the error message.
	undoForce := func() string {
		if !newKey || !st.exists {
			return ""
		}
		if err := seal.WriteSealed(newPath, newBlob); err != nil {
			return fmt.Sprintf("\nthe new seed is still in %s (could not copy it to %s: %v); the old one is in %s", sealedPath, newPath, err, prevPath)
		}
		if err := seal.WriteSealed(sealedPath, st.blob); err != nil {
			return fmt.Sprintf("\nthe new seed is in %s and %s; restoring the old one from %s failed: %v", sealedPath, newPath, prevPath, err)
		}
		_ = os.Remove(prevPath)
		return fmt.Sprintf("\nthe old seed is back in %s; the new seed is kept in %s in case a push landed remotely (delete it if no vault lists its key %s)", sealedPath, newPath, pqInfo.Fingerprint)
	}

	saveHome := func() error {
		mi.PQ = pqInfo
		mi.KeySource = &newSrc
		if mi.Signing != nil || newSigning != nil {
			mi.Signing = newSigning
			if signingLost {
				if p, err := keyprovider.SigningPath(mi.ID); err == nil {
					_ = os.Remove(p)
				}
			}
		}
		if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
			return err
		}
		if mi.Signing != nil {
			_, err := keyprovider.EnsureSigningInfo(mi)
			return err
		}
		return nil
	}

	if len(vaults) == 0 { // homeOnly: no vault lists this machine yet
		if err := saveHome(); err != nil {
			return fmt.Errorf("pq key sealed but machine-info.json not updated: %w", err)
		}
		ui.Success("%s", fmt.Sprintf("Machine %s has a post-quantum key: pq %s (sealer %s)", mi.ID, pqInfo.Fingerprint, sealerName))
		return nil
	}

	// --- publish per vault ---
	var failures []string
	done := 0
	for _, v := range vaults {
		var su *signedUpgrade
		if sc := signedCtxs[v.name()]; sc != nil {
			su = &signedUpgrade{sc: sc, home: mi, signing: newSigning, key: signKey}
		}
		if err := upgradeOneVault(v, mi.ID, pqInfo, jobs[v.name()], pqSame(publishedPQ[v.name()], pqInfo), su); err != nil {
			ui.Error("%s", fmt.Sprintf("%s: %v", v.name(), err))
			failures = append(failures, fmt.Sprintf("%s: %v", v.name(), err))
			continue
		}
		done++
		if done == 1 {
			if err := saveHome(); err != nil {
				return fmt.Errorf("pq key published but machine-info.json not updated (re-run 'pqvolt machine upgrade'): %w", err)
			}
		}
		ui.Success("%s", fmt.Sprintf("Upgraded in %s", ui.Gray(v.name())))
	}

	if done == 0 {
		note := undoForce()
		return fmt.Errorf("machine upgrade failed; no vault was changed:\n  %s%s", strings.Join(failures, "\n  "), note)
	}
	for _, s := range skipped {
		ui.Warning("%s", fmt.Sprintf("Could not open %s with the old key; ask another machine to grant this environment again", s))
	}
	if len(failures) > 0 {
		return fmt.Errorf("machine upgrade incomplete; re-run 'pqvolt machine upgrade' without --force (it reuses the sealed key):\n  %s", strings.Join(failures, "\n  "))
	}
	if vault.FileExists(prevPath) {
		_ = os.Remove(prevPath) // every vault is on the new key
		// The old seed is retired: its sealing key (<label>.old after a
		// rotation) goes too (review 4: the plain re-run after a partial
		// rotation finishes it).
		retireOldSealKey(&newSrc, mi.ID)
	}
	ui.Success("%s", fmt.Sprintf("Machine %s upgraded: pq %s (sealer %s), %d wrap(s) rewritten as v2", mi.ID, pqInfo.Fingerprint, sealerName, pending-len(skipped)))
	if pqInfo.SealedSeed != nil {
		ui.Info("%s", "The sealed pq seed is published in the vault (pq.sealed_seed): the same "+sealerName+" sealer can recover it on another computer or after losing ~/.nvolt.")
	}
	ui.Info("%s", otherVaultsNote)
	return nil
}

// otherVaultsNote: upgrade only sees ./.nvolt and the org vaults; project
// vaults in other directories still list this machine without its pq key
// (push/grant/sync/rotate there refuse until it is upgraded there too).
const otherVaultsNote = "Project vaults (.nvolt) in other directories are not upgraded: run 'pqvolt machine upgrade' in each of them."

func findVaultMachine(paths *vault.Paths, id string) (*types.MachineInfo, error) {
	ms, err := vault.ListMachines(paths)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, fmt.Errorf("machine '%s' not found in %s", id, paths.Machines)
}

// fileBackup remembers files' contents (or absence) to restore them.
type fileBackup map[string][]byte // nil value: file did not exist

func (b fileBackup) add(path string) {
	if _, ok := b[path]; ok {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b[path] = nil
		return
	}
	b[path] = data
}

// restoreIn writes the saved bytes back (or removes a file that did not
// exist). repoPath is the vault's git work tree ("" for a non-git vault);
// call it after the checkpoint's rollback. Files git tracks there are skipped, because the git
// rollback (reset --hard) already put them back from the repository with
// git's own line-ending conversion. Rewriting the saved bytes on top could
// swap CRLF for LF (core.autocrlf=true clones on Windows) and leave the
// file listed as modified, blocking every later pull (rc2 PC finding 5).
func (b fileBackup) restoreIn(repoPath string) {
	for p, data := range b {
		if repoPath != "" && git.IsTracked(repoPath, p) {
			continue
		}
		if data == nil {
			_ = os.Remove(p)
			continue
		}
		_ = vault.WriteFileAtomic(p, data, vault.FilePerm)
	}
}

// upgradeOneVault publishes pq and rewrites jobs as v2 in one vault, then
// commits and pushes an org vault. On any error the vault is put back as it
// was (files restored; an org vault's branch reset to its previous commit).
func upgradeOneVault(v upgradeVault, machineID string, pqInfo *types.PQInfo, jobs []rewrapJob, pqPublished bool, su *signedUpgrade) (err error) {
	mp := v.machinesPaths()
	backup := fileBackup{}
	backup.add(mp.GetMachineInfoPath(machineID))
	backup.add(filepath.Join(mp.Machines, model.MarkerFileName))
	for _, j := range jobs {
		backup.add(j.paths.GetWrappedKeyPath(j.env, machineID))
	}
	var cp *git.Checkpoint
	if v.global {
		if cp, err = git.NewCheckpoint(v.repoPath); err != nil {
			return err
		}
	}
	defer func() {
		if err == nil {
			return
		}
		repo := ""
		if v.global {
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
			repo = v.repoPath
		}
		backup.restoreIn(repo)
	}()

	// Test hook, swtpm e2e builds only (testhook_inject_on.go).
	if err := injectedUpgradeFailure(); err != nil {
		return err
	}
	if su != nil {
		skip, err := su.upgrade(v, pqInfo, jobs, pqPublished)
		if err != nil || skip {
			return err
		}
	} else if err := upgradeUnsignedVault(mp, machineID, pqInfo, jobs, pqPublished); err != nil {
		return err
	}

	if v.global {
		pathsToAdd := []string{vault.MachinesDir}
		pathsToAdd = append(pathsToAdd, v.projects...)
		msg := fmt.Sprintf("Upgrade machine %s to hybrid (ML-KEM-768)", machineID)
		if err := git.CommitAndPush(v.repoPath, msg, pathsToAdd...); err != nil {
			return err
		}
	}
	return nil
}

// upgradeUnsignedVault publishes pq and rewrites jobs as v2 in an unsigned
// vault (the 1.0.25.3 path).
func upgradeUnsignedVault(mp *vault.Paths, machineID string, pqInfo *types.PQInfo, jobs []rewrapJob, pqPublished bool) error {
	if !pqPublished {
		if err := vault.PublishMachinePQ(mp, machineID, pqInfo); err != nil {
			return err
		}
	}
	m, err := findVaultMachine(mp, machineID)
	if err != nil {
		return err
	}
	if m.PQ == nil || m.PQ.PublicKey != pqInfo.PublicKey {
		return errors.New("published pq block does not match the new key")
	}
	// Check every wrap before writing any (vault policy, key parsing).
	for _, j := range jobs {
		if err := vault.CoreVault(j.paths).CheckWrappable(m); err != nil {
			return err
		}
	}
	// Item 25 C's staged writer (temp + fsync + rename, old copy kept until
	// the rename): one wrap per environment; the vault as a whole is still
	// put back by the restore below if a later job or the push fails.
	for _, j := range jobs {
		if err := vault.CoreVault(j.paths).WrapAll([]*types.MachineInfo{m}, j.env, j.masterKey, j.grantedBy); err != nil {
			return err
		}
	}
	return nil
}

// signedUpgrade is machine upgrade's state for one signed vault: the vault,
// this machine's home record, its signing block for the new keys (nil when
// the signing seed was lost) and its signing key.
type signedUpgrade struct {
	sc      *signedCtx
	home    *types.MachineInfo
	signing *types.SigningInfo
	key     *sign.PrivateKey
}

// upgrade publishes the machine file with the new pq key and the re-wrapped
// signing seed, self-signed by the unchanged signing key (spec 4: the
// change is signed by the previous key), then wraps every environment key
// in jobs again for the new keys (Signed.Grant: verified, version 3). With
// the signing seed lost, the vault is left unchanged (skip) and the way out
// is printed.
func (su *signedUpgrade) upgrade(v upgradeVault, pqInfo *types.PQInfo, jobs []rewrapJob, pqPublished bool) (skip bool, err error) {
	id := su.home.ID
	if su.signing == nil || su.key == nil {
		ui.Warning("%s", fmt.Sprintf("%s: this machine's signing key cannot be recovered: ask a member to remove and re-admit %s (pqvolt machine rm %s, then pqvolt machine grant %s --readmit)", v.name(), id, id, id))
		return true, nil
	}
	if !pqPublished || !machineFileCurrent(su.sc, su.home.ID, pqInfo, su.signing) {
		m := *su.home
		m.PQ = pqInfo
		m.Signing = su.signing
		if err := vault.PublishMachineSigned(v.machinesPaths(), &m, su.key, su.sc.sv.VaultID); err != nil {
			return false, err
		}
	}
	if err := su.sc.reopen(); err != nil {
		return false, err
	}
	by := vaultops.Signer{MachineID: id, Key: su.key}
	var ws []vaultops.SignedWrite
	for _, j := range jobs {
		psc, err := su.sc.forProject(j.project)
		if err != nil {
			return false, err
		}
		w, _, err := psc.sv.Grant(j.env, id, j.masterKey, by)
		if err != nil {
			return false, err
		}
		ws = append(ws, w...)
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		return false, err
	}
	if err := su.sc.reopen(); err != nil {
		return false, err
	}
	return false, su.sc.sv.Commit(su.sc.trustPath)
}

// machineFileCurrent reports whether the vault's machine file of id already
// carries pq and signing (verified, self-signed).
func machineFileCurrent(sc *signedCtx, id string, pq *types.PQInfo, si *types.SigningInfo) bool {
	m, err := verifiedMachineFile(sc, id)
	return err == nil && m.PQ != nil && m.PQ.PublicKey == pq.PublicKey && m.Signing != nil &&
		m.Signing.WrappedSeed != nil && si.WrappedSeed != nil &&
		m.Signing.WrappedSeed.PQ.PublicKeyFingerprint == si.WrappedSeed.PQ.PublicKeyFingerprint
}

// upgradeSigning re-wraps this machine's signing seed for the new pq key
// (signing key unchanged): opened with the pq key it was wrapped for. No
// signing block: nothing to do. lost: that pq key is gone (--force after a
// lost seed); the block is dropped (a later join makes a new one).
func upgradeSigning(mi *types.MachineInfo, pqInfo *types.PQInfo, pqByFP map[string]hybrid.PQKey, classical func() (hybrid.ClassicalKey, error)) (si *types.SigningInfo, key *sign.PrivateKey, lost bool, err error) {
	if mi.Signing == nil || mi.Signing.WrappedSeed == nil {
		return nil, nil, false, nil
	}
	w := mi.Signing.WrappedSeed
	old := pqByFP[w.PQ.PublicKeyFingerprint]
	if old == nil {
		return nil, nil, true, nil
	}
	ck, err := classical()
	if err != nil {
		return nil, nil, false, err
	}
	seed, err := members.UnwrapSeed(mi, ck, old)
	if err != nil {
		// Only a seed these keys provably cannot open is lost (review 25.4
		// B-M6); a token that is busy, a PIN or touch that timed out, or
		// any other failure aborts the upgrade with nothing changed.
		if errors.Is(err, hybrid.ErrAuthFailed) || errors.Is(err, members.ErrSeedMismatch) {
			return nil, nil, true, nil
		}
		return nil, nil, false, fmt.Errorf("cannot open this machine's signing seed (nothing was changed; run the upgrade again): %w", err)
	}
	defer clear(seed)
	key, err = sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, nil, false, err
	}
	if w.PQ.PublicKeyFingerprint == pqInfo.Fingerprint {
		return mi.Signing, key, false, nil
	}
	m := *mi
	m.PQ = pqInfo
	si, err = members.RewrapSigningSeed(&m, key, seed)
	if err != nil {
		key.Wipe()
		return nil, nil, false, err
	}
	return si, key, false, nil
}

// wrapPQFingerprint is a wrap file's pq.public_key_fingerprint ("" if none).
func wrapPQFingerprint(data []byte) string {
	var w struct {
		PQ struct {
			FP string `json:"public_key_fingerprint"`
		} `json:"pq"`
	}
	_ = json.Unmarshal(data, &w)
	return w.PQ.FP
}

func init() {
	machineUpgradeCmd.Flags().StringVar(&machineUpgradeSealer, "sealer", sealerAuto, "Seed sealer: auto|software|keychain|tpm|fido2")
	machineUpgradeCmd.Flags().BoolVar(&machineUpgradeRepublish, "republish-pq", false, "Publish this machine's current pq key in vaults that list an older one (after a rotation elsewhere); wraps under the old key need a re-grant")
	machineUpgradeCmd.Flags().BoolVar(&machineUpgradeForce, "force", false, "Create a new pq key even if one exists (v2 wraps under the old key are lost)")
	machineUpgradeCmd.Flags().Var(publishFlag{&machineUpgradePublish}, "publish-sealed", "Publish the sealed pq seed in the vault (default: fido2 or already published); =false removes it")
	machineUpgradeCmd.Flags().Lookup("publish-sealed").NoOptDefVal = "true"
	machineCmd.AddCommand(machineUpgradeCmd)
}

// publishFlag is the tri-state --publish-sealed flag ("" unset, "true", "false").
type publishFlag struct{ v *string }

func (f publishFlag) String() string {
	if f.v == nil {
		return ""
	}
	return *f.v
}

func (f publishFlag) Set(s string) error {
	switch strings.ToLower(s) {
	case "true", "1", "yes":
		*f.v = "true"
	case "false", "0", "no":
		*f.v = "false"
	default:
		return fmt.Errorf("--publish-sealed takes true or false, not %q", s)
	}
	return nil
}

func (publishFlag) Type() string { return "bool" }

// replacedKeys is the Replaces list of a machine's pq key fp (review 5):
// for a new key, the previous key (old, if any) and what it replaced; for
// the same key, what home's machine-info already lists. Newest first, at
// most 8 entries.
func replacedKeys(old *types.PQInfo, fp string, newKey bool) []string {
	if old == nil {
		return nil
	}
	var out []string
	if newKey {
		if old.Fingerprint != "" && old.Fingerprint != fp {
			out = append(out, old.Fingerprint)
		}
	} else if old.Fingerprint != fp {
		return nil
	}
	for _, r := range old.Replaces {
		if r != fp && !contains(out, r) {
			out = append(out, r)
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
