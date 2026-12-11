package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Signed vaults (release 1.0.25.3) in the apps' Go core: the same S2 rules
// as the CLI (pkg/core/vaultops.Signed), with this device's trust store in
// the app data directory (<dataDir>/trust/<trust.FileName(location)>). The
// vault ID is pinned only from the QR link (AddRepoWithVault, checked
// against the clone's genesis) or after the user confirmed it
// (TrustVault); never from repo content alone.

// Directories under dataDir.
const (
	trustDirName = "trust"
	sigDirName   = "sig"
)

// errConfirmFirstText is the error of any operation on a signed vault whose
// vault ID this device has not pinned yet (the app shows the trust sheet:
// VaultStatus, then TrustVault).
const errConfirmFirstText = "signed vault: confirm the vault ID first"

// errSignerMissingText: the environment is unlocked but its signing key is
// not (an unlock made before a Sync that switched the vault to signed).
const errSignerMissingText = "signed vault: this device's signing key is not available: unlock again"

// confirmFirstError is errConfirmFirstText; it matches vaultops.ErrNotPinned
// and carries the vault ID and members found (errors.As
// *vaultops.NotPinnedError).
type confirmFirstError struct{ np *vaultops.NotPinnedError }

func (e *confirmFirstError) Error() string { return errConfirmFirstText }
func (e *confirmFirstError) Unwrap() error { return e.np }

// trustLocation names a repo's vault for its trust store: the same string
// the CLI uses for the same remote (trust.LocationKey of the repo URL, plus
// "#.nvolt" for a project vault), so a phone and a laptop pin the same
// thing.
//
// The kind is the one recorded when the repo was added (review 25.4 C-H2),
// never re-detected from the clone: a remote commit that adds or removes a
// root .nvolt/ must not move a pinned vault to another, empty trust store.
func (c *Client) trustLocation(r *repoEntry) string {
	return c.trustLocationFor(r, recordedKind(r, c.repoDir(r.ID)))
}

func (c *Client) trustLocationFor(r *repoEntry, kind string) string {
	sub := ""
	if kind == kindProject {
		sub = vault.NvoltDir
	}
	return trust.LocationKey(r.URL, sub, c.repoDir(r.ID))
}

// recordedKind is r's kind as recorded at add (detected for an entry
// without one).
func recordedKind(r *repoEntry, dir string) string {
	if r.Kind == kindOrg || r.Kind == kindProject {
		return r.Kind
	}
	return detectKind(dir)
}

// errKindChanged: the clone's vault layout (org or project) is not the one
// the repo was added with, and this device pinned the vault.
var errKindChanged = errors.New("vault layout changed")

// checkKind compares the clone's layout with the recorded kind. A change is
// refused when this device has a trust store for the repo under either kind
// (a pinned signed vault must not turn into another vault, review 25.4
// C-H2); otherwise the record follows the clone (saved in repos.json).
func (c *Client) checkKind(r *repoEntry) error {
	dir := c.repoDir(r.ID)
	got, want := detectKind(dir), recordedKind(r, dir)
	if got == want {
		return nil
	}
	for _, k := range []string{kindOrg, kindProject} {
		tr, err := trust.Load(c.trustPath(c.trustLocationFor(r, k)))
		if err != nil {
			return err
		}
		if tr.Pinned() != "" || len(tr.Machines) > 0 || len(tr.Envs) > 0 {
			return fmt.Errorf("%w: %s was added as %s vault and now looks like %s vault; refused (this device trusts a signed vault there: "+
				"a layout switch in git could hide it). Remove and re-add the repo only if the switch is intended", errKindChanged, r.ID, kindName(want), kindName(got))
		}
	}
	rs, err := c.loadRepos()
	if err != nil {
		return err
	}
	for i := range rs {
		if rs[i].ID == r.ID {
			rs[i].Kind = got
		}
	}
	r.Kind = got
	return c.saveRepos(rs)
}

func kindName(k string) string {
	if k == kindProject {
		return "a project"
	}
	return "an org"
}

func (c *Client) trustPath(location string) string {
	return filepath.Join(c.dataDir, trustDirName, trust.FileName(location))
}

// loadTrust loads the trust store of r (empty when none) and its path.
func (c *Client) loadTrust(r *repoEntry) (*trust.Store, string, error) {
	if err := c.checkKind(r); err != nil {
		return nil, "", err
	}
	loc := c.trustLocation(r)
	tp := c.trustPath(loc)
	// a pin under an older spelling of this location moves here (review
	// 25.4 A6: GitHub owner/repo case); see trust.LoadMigrating
	dir := c.repoDir(r.ID)
	sub, root := "", dir
	if recordedKind(r, dir) == kindProject {
		sub, root = vault.NvoltDir, projectRoot(dir)
	}
	id := vaultops.GenesisVaultID(vaultops.Vault{MachinesDir: filepath.Join(root, vault.MachinesDir)})
	tr, err := trust.LoadMigrating(tp, loc, trust.LegacyLocationKeys(r.URL, sub, dir), c.trustPath, id)
	if err != nil {
		return nil, "", err
	}
	if tr.Location == "" {
		tr.Location = loc
	}
	return tr, tp, nil
}

// orgProjects lists the projects of the org vault cloned at dir: root dirs
// holding secrets/ or wrapped_keys/ (machines/ and members/ excluded).
func orgProjects(dir string) ([]string, error) {
	ds, err := subdirs(dir)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range ds {
		if d == vault.MachinesDir || d == members.Dir {
			continue
		}
		if isDir(filepath.Join(dir, d, vault.SecretsDir)) || isDir(filepath.Join(dir, d, vault.WrappedKeysDir)) {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out, nil
}

// signedView is vaultFor for opening a signed vault: an org vault needs a
// project, so a machine-level call (project "") uses the first project, or
// "default" when there is none (membership, machine files and the trust
// store do not depend on it).
func (c *Client) signedView(repoID, project string) (vaultops.Vault, *repoEntry, error) {
	r, err := c.findRepo(repoID)
	if err != nil {
		return vaultops.Vault{}, nil, err
	}
	v, err := c.signedViewEntry(r, project)
	return v, r, err
}

func (c *Client) signedViewEntry(r *repoEntry, project string) (vaultops.Vault, error) {
	v, dir, err := c.vaultForEntry(r, project)
	if err != nil {
		return v, err
	}
	if project == "" && detectKind(dir) == kindOrg {
		ps, err := orgProjects(dir)
		if err != nil {
			return v, err
		}
		p := "default"
		if len(ps) > 0 {
			p = ps[0]
		}
		if v, _, err = c.vaultForEntry(r, p); err != nil {
			return v, err
		}
	}
	return v, nil
}

// signedRepo is a signed vault opened for one call: the verified vault and
// where its trust store is saved.
type signedRepo struct {
	sv        *vaultops.Signed
	trustPath string
	entry     *repoEntry
}

// commit saves what this call verified into the trust store.
func (s *signedRepo) commit() error { return s.sv.Commit(s.trustPath) }

// signedFor opens project of repoID as a signed vault. An unsigned vault
// gives nil, nil after vaultops.CheckNotDowngraded (a location pinned as
// signed that shows neither a genesis nor the signed marker is refused). An
// unpinned signed vault gives the "confirm the vault ID first" error
// (matches vaultops.ErrNotPinned); nothing is pinned here.
func (c *Client) signedFor(repoID, project string) (*signedRepo, error) {
	v, r, err := c.signedView(repoID, project)
	if err != nil {
		return nil, err
	}
	tr, tp, err := c.loadTrust(r)
	if err != nil {
		return nil, err
	}
	if !vaultops.IsSigned(v) {
		return nil, vaultops.CheckNotDowngraded(v, tr)
	}
	sv, err := vaultops.OpenSigned(v, tr)
	var np *vaultops.NotPinnedError
	if errors.As(err, &np) {
		return nil, &confirmFirstError{np: np}
	}
	if err != nil {
		return nil, err
	}
	return &signedRepo{sv: sv, trustPath: tp, entry: r}, nil
}

// checkSigned is signedFor for calls that only need the pin check (and the
// downgrade check) before their unchanged code path.
func (c *Client) checkSigned(repoID, project string) error {
	_, err := c.signedFor(repoID, project)
	return err
}

// foundVaultID is the vault ID of the signed vault v found in its genesis
// (members resolved without a pin).
func foundVaultID(v vaultops.Vault, location string) (string, error) {
	_, err := vaultops.OpenSigned(v, trust.New(location))
	var np *vaultops.NotPinnedError
	if errors.As(err, &np) {
		return np.VaultID, nil
	}
	if err == nil {
		return "", errors.New("signed vault: no vault ID found")
	}
	return "", err
}

// qrMismatchErr is AddRepoWithVault's error for a clone whose genesis names
// another vault than the QR code.
func qrMismatchErr(want, found string) error {
	return members.Errorf([]error{vaultops.ErrVaultIDMismatch},
		"signed vault: the QR code's vault ID (%s) does not match this repository's vault (%s): not added",
		sign.ShortVaultID(want), sign.ShortVaultID(found))
}

const errQRUnsignedText = "signed vault: the QR code names a signed vault but this repository is not signed: not added"

// pinFromQR checks the clone of r against vaultID (the QR link's vault
// parameter) and pins it: the clone must be a signed vault whose genesis
// names vaultID. The trust store learns the vault's keys.
func (c *Client) pinFromQR(r *repoEntry, vaultID string) error {
	v, err := c.signedViewEntry(r, "")
	if err != nil {
		return err
	}
	if !vaultops.IsSigned(v) {
		return errors.New(errQRUnsignedText)
	}
	tr, tp, err := c.loadTrust(r)
	if err != nil {
		return err
	}
	found, err := foundVaultID(v, tr.Location)
	if err != nil {
		return err
	}
	if found != vaultID {
		return qrMismatchErr(vaultID, found)
	}
	if err := tr.Pin(found); err != nil {
		return err
	}
	sv, err := vaultops.OpenSigned(v, tr)
	if err != nil {
		return err
	}
	return sv.Commit(tp)
}

// AddRepoWithVault is AddRepo for a QR link that carries a signed vault's ID
// (ParseLink "vault_id"). vaultID "" is AddRepo. Otherwise the clone must be
// a signed vault whose genesis names vaultID: then the ID is pinned (the
// device trusts this vault from now on, no confirmation sheet needed).
// Another ID, an unsigned repository or a vault that does not verify is an
// error and the clone is removed (nothing is added). For a URL that is
// already added, the same check pins it (an error leaves the repo as it
// was).
func (c *Client) AddRepoWithVault(url, vaultID string) (string, error) {
	vaultID = strings.TrimSpace(vaultID)
	if vaultID == "" {
		return c.AddRepo(url)
	}
	if err := sign.CheckVaultID(vaultID); err != nil {
		return "", fmt.Errorf("signed vault: the QR code's vault ID is invalid: %w", err)
	}
	return c.addRepo(url, vaultID)
}

// memberStatusJSON is one machine of VaultStatus.
type memberStatusJSON struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	SigningFP string `json:"signing_fp"`
}

type vaultStatusJSON struct {
	Signed   bool               `json:"signed"`
	VaultID  string             `json:"vault_id"`
	Short    string             `json:"short"`
	Pinned   bool               `json:"pinned"`
	Switched bool               `json:"switched"`
	Members  []memberStatusJSON `json:"members"`
}

// Machine statuses in signed vaults (VaultStatus, ListMachines, ListAccess,
// GrantInfo).
const (
	statusMember     = "member"
	statusPending    = "pending"
	statusNotMember  = "not-member"
	statusRemoved    = "removed"
	statusUnverified = "unverified"
)

// statusLabel is a machine's status for the apps: member, pending,
// not-member, removed, or unverified (its machine file does not verify).
func statusLabel(m vaultops.MachineStatus) string {
	if m.Problem != "" {
		return statusUnverified
	}
	return memberStatus(m.Status)
}

func memberStatus(s members.Status) string {
	switch s {
	case members.StatusMember:
		return statusMember
	case members.StatusPending:
		return statusPending
	case members.StatusRemoved:
		return statusRemoved
	}
	return statusNotMember
}

// signingFP is the signing key fingerprint shown for a machine: the key
// membership accepted, else the one its (verified) machine file publishes.
func signingFP(sv *vaultops.Signed, m vaultops.MachineStatus) string {
	if k, ok := sv.State.KeyOf(m.Info.ID); ok {
		return k.Fingerprint()
	}
	if m.Problem == "" && m.Info.Signing != nil {
		return m.Info.Signing.Fingerprint
	}
	return ""
}

// VaultStatus returns the signed-vault state of a repo, as JSON
//
//	{"signed": bool, "vault_id": "", "short": "", "pinned": bool, "switched": bool,
//	 "members": [{"id": "", "status": "member|pending|not-member|removed|unverified", "signing_fp": ""}]}
//
// for the trust sheet: vault_id is the ID found in the vault (the pinned one
// once pinned), short its 20-character form, pinned whether this device
// trusts it, switched whether the repo was added unsigned and is signed now
// (another machine switched it: S5 picks the sheet header), members every
// machine file with its membership status. An unsigned repo gives
// {"signed": false, ...} with empty fields. Nothing is pinned or saved.
func (c *Client) VaultStatus(repoID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, r, err := c.signedView(repoID, "")
	if err != nil {
		return "", err
	}
	tr, _, err := c.loadTrust(r)
	if err != nil {
		return "", err
	}
	out := vaultStatusJSON{Members: []memberStatusJSON{}}
	if !vaultops.IsSigned(v) {
		if err := vaultops.CheckNotDowngraded(v, tr); err != nil {
			return "", err
		}
		return jsonString(out)
	}
	out.Signed, out.Switched, out.Pinned = true, !r.SignedAtAdd, tr.Pinned() != ""
	sv, err := vaultops.OpenSigned(v, tr)
	var np *vaultops.NotPinnedError
	if errors.As(err, &np) {
		// resolve against the found ID in memory only (never saved) to show
		// every machine's status
		if err := tr.Pin(np.VaultID); err != nil {
			return "", err
		}
		sv, err = vaultops.OpenSigned(v, tr)
	}
	if err != nil {
		return "", err
	}
	out.VaultID, out.Short = sv.VaultID, sign.ShortVaultID(sv.VaultID)
	ms, err := sv.Machines()
	if err != nil {
		return "", err
	}
	seen := map[string]bool{}
	for _, m := range ms {
		seen[m.Info.ID] = true
		out.Members = append(out.Members, memberStatusJSON{ID: m.Info.ID, Status: statusLabel(m), SigningFP: signingFP(sv, m)})
	}
	// members whose machine file is missing
	for _, m := range sv.State.Members() {
		if seen[m.MachineID] {
			continue
		}
		seen[m.MachineID] = true
		out.Members = append(out.Members, memberStatusJSON{ID: m.MachineID, Status: memberStatus(sv.State.StatusOf(m.MachineID)), SigningFP: m.SigningFP()})
	}
	sort.SliceStable(out.Members, func(i, j int) bool { return out.Members[i].ID < out.Members[j].ID })
	return jsonString(out)
}

// TrustVault pins a signed vault's ID after the app showed it (VaultStatus:
// vault ID and members) and the user confirmed. vaultID must be the ID found
// in the vault (else an error matching vaultops.ErrVaultIDMismatch). If
// machineID (this device's machine; "" to skip) is a pending member (the
// vault was switched to signed by another machine) whose machine file has
// no signing key of this device yet, the device publishes one: a fresh
// signing seed wrapped to the device's public keys from its machine file (no
// unseal, no prompt), its machine file self-signed with it, pushed as
// "pqvolt: publish signing key of <id>". A member must still vouch for it
// (Vouch, `pqvolt machine vouch`) before it can sign changes.
func (c *Client) TrustVault(repoID, vaultID, machineID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	vaultID = strings.TrimSpace(vaultID)
	if err := sign.CheckVaultID(vaultID); err != nil {
		return err
	}
	if machineID != "" {
		if err := checkName("machine id", machineID); err != nil {
			return err
		}
	}
	v, r, err := c.signedView(repoID, "")
	if err != nil {
		return err
	}
	tr, tp, err := c.loadTrust(r)
	if err != nil {
		return err
	}
	if !vaultops.IsSigned(v) {
		if err := vaultops.CheckNotDowngraded(v, tr); err != nil {
			return err
		}
		return errors.New("signed vault: this repository is not a signed vault")
	}
	found := tr.Pinned()
	if found == "" {
		if found, err = foundVaultID(v, tr.Location); err != nil {
			return err
		}
	}
	if vaultID != found {
		return members.VaultIDMismatch(vaultID, found)
	}
	if err := tr.Pin(found); err != nil {
		return err
	}
	sv, err := vaultops.OpenSigned(v, tr)
	if err != nil {
		return err
	}
	if err := sv.Commit(tp); err != nil {
		return err
	}
	if machineID == "" {
		return nil
	}
	return c.publishPendingSigning(r.ID, machineID)
}

// sigPath is where this device keeps machineID's wrapped signing seed for
// repoID (a copy of its machine file's signing.wrapped_seed).
func (c *Client) sigPath(repoID, machineID string) string {
	return filepath.Join(c.dataDir, sigDirName, repoID, machineID+".json")
}

func (c *Client) writeLocalSeed(repoID, machineID string, w *types.WrappedSigningSeed) error {
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(c.sigPath(repoID, machineID), append(b, '\n'), 0o600)
}

// readLocalSeed returns the local wrapped signing seed (nil when absent).
func (c *Client) readLocalSeed(repoID, machineID string) (*types.WrappedSigningSeed, error) {
	b, err := os.ReadFile(c.sigPath(repoID, machineID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var w types.WrappedSigningSeed
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("signing seed %s: %w", c.sigPath(repoID, machineID), err)
	}
	return &w, nil
}

// ownSigningPublished reports whether m (this device's machine file in the
// vault) carries the signing block this device created (its local copy).
func (c *Client) ownSigningPublished(repoID string, m *types.MachineInfo) (bool, error) {
	if m.Signing == nil || m.Signing.WrappedSeed == nil {
		return false, nil
	}
	local, err := c.readLocalSeed(repoID, m.ID)
	if err != nil || local == nil {
		return false, err
	}
	return *local == *m.Signing.WrappedSeed, nil
}

// newSigningFor gives m a fresh signing block (a new signing seed wrapped to
// m's own classical and pq public keys) and returns m with it and the
// signing key (the caller wipes it).
func newSigningFor(m *types.MachineInfo) (*types.MachineInfo, *sign.PrivateKey, error) {
	seed, err := sign.GenerateSeed()
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	si, err := members.NewSigningInfo(m, seed)
	if err != nil {
		return nil, nil, err
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, nil, err
	}
	out := *m
	out.Signing = si
	return &out, k, nil
}

// publishPendingSigning publishes this device's signing key when machineID
// is a pending member without it (TrustVault).
func (c *Client) publishPendingSigning(repoID, machineID string) error {
	if err := c.sync(repoID); err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return err
	}
	if sr == nil || sr.sv.State.StatusOf(machineID) != members.StatusPending {
		return nil
	}
	ms, err := sr.sv.Machines()
	if err != nil {
		return err
	}
	var m *types.MachineInfo
	for _, x := range ms {
		if x.Info.ID == machineID {
			if x.Problem != "" {
				return errors.New(x.Problem)
			}
			m = x.Info
		}
	}
	if m == nil {
		return fmt.Errorf("machine %s not found in vault", machineID)
	}
	if ok, err := c.ownSigningPublished(repoID, m); err != nil || ok {
		return err
	}
	signed, key, err := newSigningFor(m)
	if err != nil {
		return err
	}
	defer key.Wipe()
	dir := c.repoDir(repoID)
	p := &vault.Paths{Machines: sr.sv.MachinesDir}
	machinePath := p.GetMachineInfoPath(machineID)
	original, err := os.ReadFile(machinePath)
	if err != nil {
		return err
	}
	if err := vault.PublishMachineSigned(p, signed, key, sr.sv.VaultID); err != nil {
		return err
	}
	if err := c.push(repoID, "pqvolt: publish signing key of "+machineID, []string{relPath(dir, machinePath)}); err != nil {
		writeFileAtomic(machinePath, original, 0o644)
		return err
	}
	return c.writeLocalSeed(repoID, machineID, signed.Signing.WrappedSeed)
}

// ForgetTrust is `pqvolt vault forget-trust` for the apps: it removes this
// device's trust store for the repo's vault (the pinned vault ID, the keys,
// removals and key chains it remembered) and drops the repo's unlocked keys.
// Use only when the vault was deliberately deleted and re-created at the
// same remote (a pinned location refuses any other vault for ever). The next
// operation then needs the vault ID confirmed again (VaultStatus, then
// TrustVault), as on a first contact. Nothing pinned (or an unsigned vault):
// nothing to do, no error. The clone and this device's identity stay.
func (c *Client) ForgetTrust(repoID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	tp := c.trustPath(c.trustLocation(r))
	if err := os.Remove(tp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c.dropRepoKeys(r.ID)
	return nil
}
