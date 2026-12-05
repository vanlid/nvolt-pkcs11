package cli

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

// `pqvolt machine forget` (rc2 item 26): local cleanup of a machine
// identity's key material, so a key that left the vault (machine rm), was
// moved (rebind) or replaced (pq rotation) cannot open old wraps from the
// vault's git history with what stays on this computer. Local only: vaults
// are never changed. The plan is planForget (forget_plan.go).

var machineForgetRetired, machineForgetForce, machineForgetYes bool

var machineForgetCmd = &cobra.Command{
	Use:   "forget [<id>]",
	Short: "Delete a machine identity's key material from this computer",
	Long: `Delete what this computer holds of a machine identity's keys: its key pair
on a TPM or SoftHSM-type PKCS#11 token and its post-quantum sealing keys there
(C_DestroyObject), its macOS keychain item and Secure Enclave key, its sealed
post-quantum seed (~/.nvolt/pq/<id>.sealed), pqvolt's own software key copy
(~/.nvolt/private_key.pem) and, for this computer's identity, its
machine-info.json. Vaults are not changed.

Never touched: a YubiKey/PIV slot (only pqvolt's reference to it goes; the
slot is the owner's to manage), an SSH key file referenced in place with
--privkey (it is yours), a FIDO2 credential on a security key, and token store
backups (listed; delete them yourself).

Refused while the machine is still in the vault in the current directory or
in an org vault under ~/.nvolt/orgs/ (these are local clones: 'git pull' them
if in doubt), unless --force. It lists exactly what it deletes and asks;
--yes skips the question (needed when stdin is not a terminal).

--retired deletes only what this computer's identity no longer uses: the old
backing a rebind left behind (the token key after 'rebind --software', the
software key after 'rebind --pkcs11'), and the seed and sealing key a
post-quantum key rotation replaced (refused while a vault still lists the old
pq key, unless --force).

Examples:
  pqvolt machine forget old-laptop-3f2a1b
  pqvolt machine forget --retired
  pqvolt machine forget ci-runner-9c1d --yes`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id := ""
		if len(args) == 1 {
			id = args[0]
		}
		return runMachineForget(id, machineForgetRetired, machineForgetForce, machineForgetYes)
	},
}

func init() {
	machineForgetCmd.Flags().BoolVar(&machineForgetRetired, "retired", false, "Only key material this computer's identity no longer uses (after rebind or a pq key rotation)")
	machineForgetCmd.Flags().BoolVar(&machineForgetForce, "force", false, "Forget even though a vault still lists the machine (or the old pq key)")
	machineForgetCmd.Flags().BoolVar(&machineForgetYes, "yes", false, "Do not ask for confirmation (scripts)")
	machineCmd.AddCommand(machineForgetCmd)
}

// Seams for tests.
var (
	forgetTokenObjects = keyprovider.ForgetTokenObjects
	deleteKeychainSeed = keyprovider.DeleteKeychainSeedItem
	keychainSeedExists = keyprovider.KeychainSeedItemExists
)

func forgetCmdLine(id string, retired bool) string {
	if retired {
		return "pqvolt machine forget --retired"
	}
	return "pqvolt machine forget " + id
}

func runMachineForget(id string, retired, force, yes bool) error {
	if id == "" {
		mi, err := vault.LoadMachineInfo()
		switch {
		case retired && err == nil:
			id = mi.ID
		case err == nil:
			return fmt.Errorf("name the machine to forget: pqvolt machine forget <id> (this computer's identity is %s; --retired forgets only what it no longer uses)", mi.ID)
		default:
			return errors.New("name the machine to forget: pqvolt machine forget <id>")
		}
	}
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return fmt.Errorf("invalid machine id %q", id)
	}
	st, err := gatherForget(id, retired)
	if err != nil {
		return err
	}
	if retired && (st.Current == nil || st.Current.ID != id) {
		return fmt.Errorf("--retired is for this computer's identity only; for machine %s use 'pqvolt machine forget %s'", id, id)
	}
	p := planForget(st)
	return applyForget(st, p, force, yes, false)
}

// applyForget shows the plan (unless shown), runs the active check and the
// confirmation, and executes it.
func applyForget(st forgetState, p forgetPlan, force, yes, shown bool) error {
	if p.empty() {
		if p.Retired {
			ui.Info("%s", fmt.Sprintf("Nothing to forget: this computer holds no key material that machine %s no longer uses.", p.ID))
		} else {
			ui.Info("%s", fmt.Sprintf("Nothing to forget: this computer holds no key material of machine %s.", p.ID))
		}
		if txt := p.describe(); txt != "" {
			fmt.Print(txt)
		}
		return nil
	}
	if !shown {
		ui.Section(fmt.Sprintf("Forget machine %s on this computer (local only; vaults are not changed)", p.ID))
		fmt.Print(p.describe())
	}

	active, repos, err := forgetActiveVaults(st, p)
	if err != nil {
		return err
	}
	if len(active) > 0 {
		what := fmt.Sprintf("machine %s is still in %s", p.ID, strings.Join(active, ", "))
		if p.Retired {
			what = fmt.Sprintf("%s still list(s) an older post-quantum key of machine %s, whose wraps need the old seed", strings.Join(active, ", "), p.ID)
		}
		stale := "These are this computer's copies as last pulled; they may be stale"
		if len(repos) > 0 {
			stale += fmt.Sprintf(" (git -C %s pull)", strings.Join(repos, " pull; git -C "))
		}
		if !force {
			hint := fmt.Sprintf("remove it first ('pqvolt machine rm %s' from a machine with access)", p.ID)
			if p.Retired {
				hint = "finish the rotation there first ('pqvolt machine upgrade' or 'pqvolt machine upgrade --republish-pq')"
			}
			return fmt.Errorf("refusing: %s; %s, or pass --force. %s (nothing deleted)", what, hint, stale)
		}
		ui.Warning("%s", fmt.Sprintf("--force: %s. After this, this computer can no longer open what those wraps protect (%s).", what, stale))
	}

	if !yes {
		if !stdinIsTerminal() {
			return fmt.Errorf("refusing to delete without confirmation: stdin is not a terminal; pass --yes (nothing deleted)")
		}
		fmt.Printf("\n%s (type yes): ", ui.Yellow(fmt.Sprintf("Delete the %d item(s) above? This cannot be undone.", p.count(forgetDelete)+p.count(forgetUnref))))
		var response string
		_, _ = fmt.Scanln(&response)
		if strings.TrimSpace(response) != "yes" {
			ui.Warning("Aborted")
			return errAborted("nothing deleted")
		}
	}
	if failed := executeForget(p); failed > 0 {
		return fmt.Errorf("%d item(s) could not be deleted (see above); fix the cause and run '%s' again", failed, forgetCmdLine(p.ID, p.Retired))
	}
	if p.Current && !p.Retired {
		ui.Info("%s", "This computer has no pqvolt identity any more; 'pqvolt init' or 'pqvolt join' creates a new one.")
	}
	return nil
}

// executeForget deletes the plan's items: token objects, keychain, files,
// and only when all of that worked, the retired record and machine-info
// (they tell where the rest is). It returns the number of failures.
func executeForget(p forgetPlan) int {
	failed := 0
	fail := func(what string, err error) {
		failed++
		ui.Error("%s", fmt.Sprintf("%s: %v", what, err))
	}
	var last []forgetItem
	for _, it := range p.Items {
		if it.Action == forgetKeep {
			continue
		}
		switch it.Kind {
		case kindTokenKey, kindSealKey:
			if it.Action != forgetDelete || it.Token == nil {
				continue
			}
			res, err := forgetTokenObjects(*it.Token)
			if err != nil {
				fail(it.What, err)
				continue
			}
			token, _, _ := keyprovider.ParsePKCS11URI(it.Token.Src.URI)
			switch {
			case res.KeyObjects > 0:
				ui.Success("%s", fmt.Sprintf("Destroyed %s (%d object(s))", tokenObjectName(token, it.Token.KeyID), res.KeyObjects))
			case len(it.Token.KeyID) > 0 && res.KeyMissing:
				ui.Info("%s", fmt.Sprintf("%s: already gone", tokenObjectName(token, it.Token.KeyID)))
			}
			for _, l := range res.SealKeys {
				ui.Success("%s", fmt.Sprintf("Destroyed seal key %s on token %q", l, token))
			}
		case kindKeychain:
			if err := deleteKeychainSeed(p.ID); err != nil {
				fail(it.What, err)
				continue
			}
			ui.Success("%s", "Deleted "+it.What)
		case kindPIV:
			ui.Info("%s", fmt.Sprintf("%s: untouched (PIV/YubiKey); pqvolt's reference is removed", it.What))
		case kindRetired, kindMachineInfo:
			last = append(last, it)
		case kindKeyFileRef:
			if !vault.IsKeyRefGuard(it.Path) {
				fail(it.What, errors.New("no longer the key file guard folder; not touched"))
				continue
			}
			if err := os.RemoveAll(it.Path); err != nil {
				fail(it.What, err)
				continue
			}
			ui.Success("%s", "Removed "+it.Path+" (the referenced key file itself is untouched)")
		default:
			if it.Path == "" {
				continue
			}
			if err := removeOwnedFile(it.Path); err != nil {
				fail(it.What, err)
				continue
			}
			ui.Success("%s", "Deleted "+it.Path)
			if it.ThenGuard != "" {
				if err := vault.WriteKeyRefGuard(it.Path, it.ThenGuard); err != nil {
					fail("key file guard "+it.Path, err)
				}
			}
		}
	}
	if failed > 0 {
		for _, it := range last {
			ui.Info("%s", fmt.Sprintf("Kept %s (it records what is left)", it.Path))
		}
		return failed
	}
	for _, it := range last {
		if err := removeOwnedFile(it.Path); err != nil {
			fail(it.What, err)
			continue
		}
		ui.Success("%s", "Deleted "+it.Path)
	}
	return failed
}

// removeOwnedFile deletes a regular file pqvolt wrote (never a symlink's
// target, never a directory); a missing file is fine.
func removeOwnedFile(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file; not touched", path)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is still there after delete", path)
	}
	return nil
}

// gatherForget takes the snapshot planForget works on.
func gatherForget(id string, retired bool) (forgetState, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return forgetState{}, err
	}
	st := forgetState{ID: id, Retired: retired, Root: hp.Root, PrivateKey: hp.PrivateKey, MachineInfoPath: hp.MachineInfo,
		Sealed: map[string]string{}}
	if vault.FileExists(hp.MachineInfo) {
		mi, err := vault.LoadMachineInfoFromFile(hp.MachineInfo)
		if err != nil {
			return st, fmt.Errorf("read %s: %w", hp.MachineInfo, err)
		}
		st.Current = mi
	}
	st.RecordPath = retiredRecordPath(hp.Root, id)
	if st.Record, err = loadRetiredRecord(st.RecordPath); err != nil {
		return st, err
	}
	switch {
	case st.Current != nil && st.Current.ID == id:
		st.PublicKey = st.Current.PublicKey
	case st.Record != nil && st.Record.PublicKey != "":
		st.PublicKey = st.Record.PublicKey
	default:
		if cands, err := candidateVaults(); err == nil {
			for _, v := range cands {
				if m, err := findVaultMachine(v.machinesPaths(), id); err == nil {
					st.PublicKey = m.PublicKey
					break
				}
			}
		}
	}

	if fi, err := os.Lstat(hp.PrivateKey); err == nil {
		switch {
		case fi.IsDir():
			st.PrivateKeyState = pkGuard
		case fi.Mode().IsRegular():
			st.PrivateKeyState = pkOther
			if data, err := os.ReadFile(hp.PrivateKey); err == nil {
				if spki := pemPrivateSPKI(data); spki != nil && st.PublicKey != "" && string(spki) == string(spkiOf(st.PublicKey)) {
					st.PrivateKeyState = pkMatch
				}
				clear(data)
			}
		default:
			st.PrivateKeyState = pkOther // a symlink: not pqvolt's file
		}
	}
	base := sealedPathIn(hp.Root, id)
	for _, suf := range []string{"", ".prev", ".new"} {
		blob, err := os.ReadFile(base + suf)
		if err != nil {
			continue
		}
		name, _ := seal.BlobSealerName(blob)
		st.Sealed[suf] = name
	}
	if se := filepath.Join(hp.Root, "se", id+".key"); vault.FileExists(se) {
		st.SEBlob = se
	}
	if !retired && runtime.GOOS == "darwin" {
		st.Keychain, st.KeychainErr = keychainSeedExists(id)
	}
	if st.Current != nil && st.Current.ID == id && !retired {
		st.Backups, _ = filepath.Glob(filepath.Join(hp.Root, "pkcs11.backup-*"))
	}
	return st, nil
}

// pemPrivateSPKI returns the public key (SPKI DER) of a PEM private key
// (PKCS#1, PKCS#8 or SEC1), or nil.
func pemPrivateSPKI(data []byte) []byte {
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil
	}
	var pub crypto.PublicKey
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		pub = &k.PublicKey
	} else if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			pub = s.Public()
		} else if d, ok := k.(interface{ Public() crypto.PublicKey }); ok {
			pub = d.Public()
		}
	} else if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		pub = &k.PublicKey
	}
	if pub == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	return der
}

// forgetActiveVaults returns the vaults (names, and the git repos among them)
// that still need what the plan deletes: for a full forget, vaults listing
// the machine; for --retired with old pq material, vaults listing another pq
// key for it than the current one. Local copies only (no pull).
func forgetActiveVaults(st forgetState, p forgetPlan) (names, repos []string, err error) {
	if p.Retired && !p.hasPQOld() {
		return nil, nil, nil
	}
	cands, err := candidateVaults()
	if err != nil {
		return nil, nil, err
	}
	for _, v := range cands {
		m, ferr := findVaultMachine(v.machinesPaths(), p.ID)
		if ferr != nil {
			continue
		}
		if p.Retired {
			if m.PQ == nil || st.Current == nil || st.Current.PQ == nil || m.PQ.Fingerprint == st.Current.PQ.Fingerprint {
				continue
			}
		}
		names = append(names, v.name())
		if v.global {
			repos = append(repos, v.repoPath)
		}
	}
	return names, repos, nil
}

// --- retired key sources (~/.nvolt/retired/<id>.json) ---

// retiredRecord lists key backings an identity used before (rebind), so
// `machine forget --retired` can find them later: after `rebind --software`
// machine-info.json no longer names the token that still holds the key.
type retiredRecord struct {
	V         int             `json:"v"`
	MachineID string          `json:"machine_id"`
	PublicKey string          `json:"public_key"`
	KeyType   string          `json:"key_type,omitempty"`
	Sources   []retiredSource `json:"sources"`
}

type retiredSource struct {
	KeySource types.KeySource `json:"key_source"`
	RetiredAt time.Time       `json:"retired_at"`
	By        string          `json:"by"`
}

func retiredRecordPath(root, id string) string { return filepath.Join(root, "retired", id+".json") }

func loadRetiredRecord(path string) (*retiredRecord, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r retiredRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

// sameTokenKey reports whether two key sources name the same token object
// (token label and key id; the module path may differ for the same token).
func sameTokenKey(a, b *types.KeySource) bool {
	if a == nil || b == nil || a.Source != sourcePKCS11 || b.Source != sourcePKCS11 {
		return false
	}
	ta, ia, ea := keyprovider.ParsePKCS11URI(a.URI)
	tb, ib, eb := keyprovider.ParsePKCS11URI(b.URI)
	return ea == nil && eb == nil && ta == tb && string(ia) == string(ib)
}

// recordRetiredSource notes old as a retired backing of mi when a rebind
// moved the key off a token (to software, a key file or another token
// object). Software backings need no record: the leftover private_key.pem
// is found on disk.
func recordRetiredSource(mi *types.MachineInfo, old, next *types.KeySource, by string) error {
	if old == nil || old.Source != sourcePKCS11 || sameTokenKey(old, next) {
		return nil
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return err
	}
	path := retiredRecordPath(hp.Root, mi.ID)
	r, err := loadRetiredRecord(path)
	if err != nil {
		return err
	}
	if r == nil {
		r = &retiredRecord{V: 1, MachineID: mi.ID}
	}
	r.PublicKey, r.KeyType = mi.PublicKey, mi.KeyType
	for _, s := range r.Sources {
		if s.KeySource.Module == old.Module && sameTokenKey(&s.KeySource, old) {
			return nil
		}
	}
	src := *old
	src.PQSealer = "" // the backing only; the sealer stays with the identity
	r.Sources = append(r.Sources, retiredSource{KeySource: src, RetiredAt: time.Now().UTC().Truncate(time.Second), By: by})
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return vault.WriteFileAtomic(path, data, vault.PrivateKeyPerm)
}

// offerForget runs after rebind, a pq key rotation and `machine rm`: when this
// computer still holds key material the step left behind, it offers to
// forget it (asked only on a terminal with pin_mode prompt or no PIN; never
// automatic); otherwise it prints the command.
func offerForget(id string, retired bool, pinMode string) {
	st, err := gatherForget(id, retired)
	if err != nil {
		return
	}
	if retired && (st.Current == nil || st.Current.ID != id) {
		return
	}
	p := planForget(st)
	if p.empty() {
		return
	}
	cmd := forgetCmdLine(id, retired)
	what := fmt.Sprintf("This computer still holds key material of machine %s (%d item(s))", id, p.count(forgetDelete)+p.count(forgetUnref))
	if retired {
		what = fmt.Sprintf("This computer still holds key material machine %s no longer uses (%d item(s))", id, p.count(forgetDelete)+p.count(forgetUnref))
	}
	if !stdinIsTerminal() || (pinMode != "" && pinMode != "prompt") {
		ui.Info("%s", fmt.Sprintf("%s; it can still open old wraps in the vault's git history. Remove it with: %s", what, cmd))
		return
	}
	ui.Info("%s; it can still open old wraps in the vault's git history.", what)
	fmt.Print(p.describe())
	fmt.Print("Forget it now? [y/N]: ")
	var answer string
	_, _ = fmt.Scanln(&answer)
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		ui.Info("%s", "Kept. Remove it later with: "+cmd)
		return
	}
	if err := applyForget(st, p, false, true, true); err != nil {
		ui.Warning("%s", err.Error())
	}
}
