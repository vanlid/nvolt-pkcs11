package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Signed vaults (release 1.0.25.3) in the CLI. Every command decides with
// openSigned whether the vault is signed: unsigned vaults keep their code
// paths untouched (after the downgrade check), signed vaults go through
// vaultops.Signed with this machine's trust store
// ~/.nvolt/trust/<trust.FileName(location)>.

// errSignedNotYet: a command whose signed-vault path is not built yet.
var errSignedNotYet = errors.New("signed vault: this command does not support signed vaults yet")

// vaultIDEnv names the vault ID a script expects (first contact without a
// terminal), for any command.
const vaultIDEnv = "PQVOLT_VAULT_ID"

// signedCtx is a signed vault opened for one command: the verified vault,
// where its trust store is saved, and this machine's keys (loaded lazily,
// once; the signer at most once).
type signedCtx struct {
	sv        *vaultops.Signed
	trustPath string
	vaultPath string
	keys      *machineKeys
}

// machineKeys loads this machine's classical and pq keys once per command,
// and its signing key at most once (one unseal where the sealer needs one,
// spec 7). Read-only commands never call signer.
type machineKeys struct {
	ck      hybrid.ClassicalKey
	closeFn func() error
	pq      hybrid.PQKey
	loaded  bool
	signed  *vaultops.Signer
}

func newMachineKeys() *machineKeys { return &machineKeys{} }

// load returns the classical and pq keys (loaded on the first call).
func (k *machineKeys) load() (hybrid.ClassicalKey, hybrid.PQKey, error) {
	if k.loaded {
		return k.ck, k.pq, nil
	}
	ck, closeFn, err := loadClassicalKey()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load machine key: %w", err)
	}
	pq, err := loadPQKey()
	if err != nil {
		_ = closeFn()
		return nil, nil, fmt.Errorf("failed to load machine pq key: %w", err)
	}
	k.ck, k.closeFn, k.pq, k.loaded = ck, closeFn, pq, true
	return ck, pq, nil
}

// signer opens this machine's signing key (once).
func (k *machineKeys) signer() (vaultops.Signer, error) {
	if k.signed != nil {
		return *k.signed, nil
	}
	ck, pq, err := k.load()
	if err != nil {
		return vaultops.Signer{}, err
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return vaultops.Signer{}, fmt.Errorf("failed to load machine info: %w", err)
	}
	if pq == nil {
		return vaultops.Signer{}, keyprovider.ErrNoPQForSigning
	}
	key, err := keyprovider.LoadSigner(mi, ck, pq)
	if err != nil {
		return vaultops.Signer{}, err
	}
	k.signed = &vaultops.Signer{MachineID: mi.ID, Key: key}
	return *k.signed, nil
}

// close wipes the signing key and releases the classical key.
func (k *machineKeys) close() {
	if k.signed != nil && k.signed.Key != nil {
		k.signed.Key.Wipe()
		k.signed = nil
	}
	if k.closeFn != nil {
		_ = k.closeFn()
		k.closeFn = nil
	}
	k.loaded = false
}

// absClean is p absolute with symlinks resolved where possible (a stable
// location for the trust store).
func absClean(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		a = p
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		return r
	}
	return a
}

// vaultLocation names a vault's location for its trust store
// (trust.LocationKey): an org vault by the remote URL of its clone; a
// project vault by the project repo's origin URL plus "#.nvolt" (read-only
// `git remote get-url origin`), "#<dir>/.nvolt" for a project vault in a
// subdirectory of its repository (review 25.4 B-M3: one store per project
// vault, not per repository), or its absolute .nvolt path without a remote.
func vaultLocation(vaultPath string) (string, error) {
	loc, _, err := vaultLocations(vaultPath)
	return loc, err
}

// vaultLocations is vaultLocation plus the locations an earlier pqvolt may
// have pinned the same vault under (trust.LegacyLocationKeys).
func vaultLocations(vaultPath string) (string, []string, error) {
	if vault.IsGlobalMode(vaultPath) {
		repo := absClean(vault.GetRepoPathFromVault(vaultPath))
		url, err := git.RemoteURL(repo)
		if err != nil {
			return "", nil, err
		}
		return trust.LocationKey(url, "", repo), trust.LegacyLocationKeys(url, "", repo), nil
	}
	dir := absClean(vaultPath)
	url, sub := "", vault.NvoltDir
	if git.IsGitAvailable() {
		u, err := git.RemoteURL(filepath.Dir(dir))
		if err != nil {
			return "", nil, err
		}
		url = u
		if url != "" {
			top, err := git.TopLevel(filepath.Dir(dir))
			if err != nil {
				return "", nil, err
			}
			if top != "" {
				if rel, err := filepath.Rel(absClean(top), filepath.Dir(dir)); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
					sub = filepath.ToSlash(rel) + "/" + vault.NvoltDir
				}
			}
		}
	}
	return trust.LocationKey(url, sub, dir), trust.LegacyLocationKeys(url, sub, dir), nil
}

// loadTrust loads this machine's trust store for vaultPath (empty when
// none). A pin made under an older location key of the same vault (another
// spelling of the remote, the path before a remote was added, the shared
// per-repository key of a project vault in a subdirectory) is moved to the
// current key when it names the vault's genesis, and returned unchanged
// when the vault shows no genesis, so the downgrade check refuses
// (trust.LoadMigrating, review 25.4 A6/B-M3/B-M4).
func loadTrust(vaultPath string) (*trust.Store, string, error) {
	loc, legacy, err := vaultLocations(vaultPath)
	if err != nil {
		return nil, "", err
	}
	tp, err := vault.TrustPath(loc)
	if err != nil {
		return nil, "", err
	}
	pathOf := func(l string) string {
		p, _ := vault.TrustPath(l)
		return p
	}
	id := vaultops.GenesisVaultID(coreVaultFor(vaultPath, signedProject(vaultPath, "")))
	tr, err := trust.LoadMigrating(tp, loc, legacy, pathOf, id)
	if err != nil {
		return nil, "", err
	}
	if tr.Location == "" {
		tr.Location = loc
	}
	return tr, tp, nil
}

// signedProject is the project a signed org vault is opened with for a
// machine-level command (no project of its own): vaultops.OpenSigned needs
// one; the membership, machine files and VerifyAll do not depend on it.
func signedProject(vaultPath, project string) string {
	if project != "" || !vault.IsGlobalMode(vaultPath) {
		return project
	}
	if ps := orgProjects(vaultPath); len(ps) > 0 {
		return ps[0]
	}
	return "default"
}

// coreVaultFor is the core vault of vaultPath's project ("" for a project
// vault).
func coreVaultFor(vaultPath, project string) vaultops.Vault {
	if !vault.IsGlobalMode(vaultPath) {
		project = ""
	}
	return vault.CoreVault(vault.GetVaultPaths(vaultPath, project))
}

// isSignedVault reports whether vaultPath holds a signed vault.
func isSignedVault(vaultPath string) bool {
	return vaultops.IsSigned(coreVaultFor(vaultPath, ""))
}

// checkDowngrade refuses an unsigned-looking vault at a location this
// machine pinned as signed (vaultops.CheckNotDowngraded), without opening
// or prompting.
func checkDowngrade(vaultPath string) error {
	cv := coreVaultFor(vaultPath, signedProject(vaultPath, ""))
	if vaultops.IsSigned(cv) {
		return nil
	}
	tr, _, err := loadTrust(vaultPath)
	if err != nil {
		return err
	}
	return vaultops.CheckNotDowngraded(cv, tr)
}

// openSigned opens vaultPath (project: org vault project; "" for a project
// vault or a machine-level command) as a signed vault. An unsigned vault
// gives nil, nil after vaultops.CheckNotDowngraded (a location pinned as
// signed without genesis is ErrDowngrade). The first contact asks (or takes
// PQVOLT_VAULT_ID) and pins.
func openSigned(vaultPath, project string) (*signedCtx, error) {
	return openSignedWith(vaultPath, project, "")
}

// openSignedWith is openSigned with an expected vault ID (init/join
// --vault-id).
func openSignedWith(vaultPath, project, flagID string) (*signedCtx, error) {
	tr, tp, err := loadTrust(vaultPath)
	if err != nil {
		return nil, err
	}
	cv := coreVaultFor(vaultPath, signedProject(vaultPath, project))
	if !vaultops.IsSigned(cv) {
		if err := vaultops.CheckNotDowngraded(cv, tr); err != nil {
			return nil, err
		}
		return nil, nil
	}
	sv, err := vaultops.OpenSigned(cv, tr)
	var np *vaultops.NotPinnedError
	confirmed := false
	if errors.As(err, &np) {
		if err := confirmVaultTrust(np, flagID, tr, tp); err != nil {
			return nil, err
		}
		confirmed = true
		sv, err = vaultops.OpenSigned(cv, tr)
	}
	if err != nil {
		return nil, err
	}
	// --vault-id names the vault a script expects: also when this machine
	// pinned one already (review 25.4 B-L2)
	if want := strings.TrimSpace(flagID); want != "" && want != sv.VaultID {
		return nil, members.VaultIDMismatch(want, sv.VaultID)
	}
	sc := &signedCtx{sv: sv, trustPath: tp, vaultPath: vaultPath, keys: newMachineKeys()}
	if confirmed {
		// After an opt-in by another machine this one is a pending member:
		// it publishes its signing key once (ruling: asking is enough).
		if err := publishPendingSigning(sc); err != nil {
			sc.close()
			return nil, err
		}
	}
	return sc, nil
}

// forProject is c's vault opened for another project of the same org vault
// (same trust store and keys).
func (c *signedCtx) forProject(project string) (*signedCtx, error) {
	cv := coreVaultFor(c.vaultPath, project)
	if cv.Project == c.sv.Project {
		return c, nil
	}
	sv, err := vaultops.OpenSigned(cv, c.sv.Trust)
	if err != nil {
		return nil, err
	}
	return &signedCtx{sv: sv, trustPath: c.trustPath, vaultPath: c.vaultPath, keys: c.keys}, nil
}

// reopen re-reads the vault (after writes) with the same trust store.
func (c *signedCtx) reopen() error {
	sv, err := vaultops.OpenSigned(c.sv.Vault, c.sv.Trust)
	if err != nil {
		return err
	}
	c.sv = sv
	return nil
}

// commit saves what this command verified into the trust store
// (Signed.Commit): after a write it re-reads the vault and the touched
// environments' key chains first.
func (c *signedCtx) commit(envs ...string) error {
	if err := c.reopen(); err != nil {
		return err
	}
	for _, e := range envs {
		if _, err := c.sv.EnvState(e); err != nil {
			return err
		}
	}
	return c.sv.Commit(c.trustPath)
}

// close releases the keys.
func (c *signedCtx) close() {
	if c != nil && c.keys != nil {
		c.keys.close()
	}
}

// openSignedProjects opens every project of a pull/run that is a signed
// vault (nil for unsigned ones, after their downgrade check).
// Projects of one org vault share one trust store (one signedCtx opened
// per vault, the others derived with forProject), so what each project's
// read learns is saved together.
func openSignedProjects(ps []ProjectResolvedInfo) ([]*signedCtx, error) {
	out := make([]*signedCtx, len(ps))
	opened := map[string]*signedCtx{}
	for i, p := range ps {
		if first, ok := opened[p.VaultPath]; ok {
			if first == nil {
				continue
			}
			sc, err := first.forProject(p.ProjectName)
			if err != nil {
				return nil, err
			}
			out[i] = sc
			continue
		}
		sc, err := openSigned(p.VaultPath, p.ProjectName)
		if err != nil {
			return nil, err
		}
		opened[p.VaultPath] = sc
		out[i] = sc
	}
	return out, nil
}

// signedSecrets reads every secret of env from a signed vault: this
// machine's wrap (Signed.Unwrap: verified, current key) and each secret
// (Signed.RevealSecret: verified, current key). Any file that fails fails
// the read, with the core's text naming the file. The trust store learns
// what was verified.
func signedSecrets(sc *signedCtx, env string, ck hybrid.ClassicalKey, pq hybrid.PQKey) (map[string]string, error) {
	mk, err := sc.sv.Unwrap(env, selfID(), ck, pq)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap master key: %w", err)
	}
	defer clear(mk)
	keys, err := secretKeys(sc.sv.SecretsDir, env)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, key := range keys {
		v, err := sc.sv.RevealSecret(env, key, mk)
		if err != nil {
			return nil, err
		}
		out[key] = v
	}
	if err := sc.sv.Commit(sc.trustPath); err != nil {
		return nil, err
	}
	return out, nil
}

// secretKeys lists the secret names of env (files <KEY>.enc.json), sorted.
func secretKeys(secretsDir, env string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(secretsDir, env))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if k, ok := strings.CutSuffix(e.Name(), ".enc.json"); ok && !e.IsDir() && k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// machineStatusLabel is a machine's status in a signed vault for listings:
// member, pending, not a member, removed, or unverified (its file fails).
func machineStatusLabel(m vaultops.MachineStatus) string {
	if m.Problem != "" {
		return "unverified"
	}
	switch m.Status {
	case members.StatusMember:
		return "member"
	case members.StatusPending:
		return "pending"
	case members.StatusRemoved:
		return "removed"
	}
	return "not a member"
}

// selfID is this machine's ID ("" when it has none).
func selfID() string {
	id, _ := vault.GetCurrentMachineID()
	return id
}

// trustHeader is the first line of the first-contact prompt.
func trustHeader(np *vaultops.NotPinnedError) string {
	self := selfID()
	for _, m := range np.Members {
		if self != "" && m.MachineID == self {
			return "This vault switched to signed changes (one-way)."
		}
	}
	return "This vault is signed."
}

// memberLines are the member list lines of the trust prompt.
func memberLines(ms []members.Member) []string {
	var out []string
	for _, m := range ms {
		if fp := m.SigningFP(); fp != "" {
			out = append(out, fmt.Sprintf("    %s  signing %s", m.MachineID, fp))
		} else {
			out = append(out, fmt.Sprintf("    %s  pending", m.MachineID))
		}
	}
	return out
}

// errNotTrustedNonInteractive is the first contact without a terminal and
// without an expected vault ID.
func errNotTrustedNonInteractive(vaultID string) error {
	return members.Errorf([]error{vaultops.ErrNotPinned},
		"signed vault: not trusted yet: confirm vault ID %s (run the command in a terminal, or pass --vault-id / set %s)",
		sign.ShortVaultID(vaultID), vaultIDEnv)
}

// confirmVaultTrust is the first contact (spec 5): an expected vault ID
// (flagID, else PQVOLT_VAULT_ID) must equal the vault's; otherwise the vault
// ID and member list are shown and the user confirms on a terminal. The ID
// is then pinned and the trust store saved.
func confirmVaultTrust(np *vaultops.NotPinnedError, flagID string, tr *trust.Store, trustPath string) error {
	want := strings.TrimSpace(flagID)
	if want == "" {
		want = strings.TrimSpace(os.Getenv(vaultIDEnv))
	}
	switch {
	case want != "":
		if err := sign.CheckVaultID(want); err != nil {
			return fmt.Errorf("expected vault ID: %w", err)
		}
		if want != np.VaultID {
			return members.VaultIDMismatch(want, np.VaultID)
		}
	case !stdinIsTerminal():
		return errNotTrustedNonInteractive(np.VaultID)
	default:
		fmt.Println(trustHeader(np))
		fmt.Printf("  Vault ID: %s  (%s)\n", sign.ShortVaultID(np.VaultID), np.VaultID)
		fmt.Println("  Members:")
		for _, l := range memberLines(np.Members) {
			fmt.Println(l)
		}
		fmt.Println("Compare the vault ID with 'pqvolt vault show' on a machine you trust.")
		if !askYesNo("Trust this vault? [y/N]: ") {
			return errAborted("signed vault " + sign.ShortVaultID(np.VaultID) + " not trusted")
		}
	}
	if err := tr.Pin(np.VaultID); err != nil {
		return err
	}
	return tr.Save(trustPath)
}

// askYesNo prints prompt and reads one answer: true only for y or yes.
func askYesNo(prompt string) bool {
	fmt.Print(prompt)
	var response string
	_, _ = fmt.Scanln(&response)
	r := strings.ToLower(strings.TrimSpace(response))
	return r == "y" || r == "yes"
}

// signedCommitPaths adds the signed vault's root files (members/,
// policy.json) to an org vault commit's paths when they exist.
func signedCommitPaths(repoPath string, paths ...string) []string {
	out := append([]string(nil), paths...)
	for _, p := range []string{members.Dir, model.PolicyFileName} {
		if vault.FileExists(filepath.Join(repoPath, p)) && !contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// pinVaultID pins a vault ID this machine created (init) and saves the store.
func pinVaultID(vaultPath, vaultID string) error {
	tr, tp, err := loadTrust(vaultPath)
	if err != nil {
		return err
	}
	if err := tr.Pin(vaultID); err != nil {
		return err
	}
	return tr.Save(tp)
}

// machineFileOf reads this vault's machine file of id (nil when absent).
func machineFileOf(vaultPath, id string) (*types.MachineInfo, error) {
	paths := vault.GetVaultPaths(vaultPath, "")
	if !vault.FileExists(paths.GetMachineInfoPath(id)) {
		return nil, nil
	}
	return findVaultMachine(paths, id)
}
