package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Signed-vault `vault verify` (spec 6, 9): every signature checked
// (Signed.VerifyAll), and with --fix secrets encrypted with an older master
// key repaired from this machine's own wrap history in git.

// vaultHistory reads a signed vault's git history (read-only git): repo is
// the work tree root (org clone, or the project's repository), root the
// vault's content root. Empty repo: no history.
type vaultHistory struct{ repo, root string }

func historyOf(sc *signedCtx) (vaultHistory, error) {
	root := absClean(sc.sv.Root)
	if !git.IsGitAvailable() {
		return vaultHistory{root: root}, nil
	}
	top, err := git.TopLevel(root)
	if err != nil {
		return vaultHistory{}, err
	}
	if top != "" {
		top = absClean(top)
	}
	return vaultHistory{repo: top, root: root}, nil
}

// rel is logical path lp relative to the repository root ("/"-separated).
func (h vaultHistory) rel(lp string) string {
	r, err := filepath.Rel(h.repo, filepath.Join(h.root, filepath.FromSlash(lp)))
	if err != nil {
		return lp
	}
	return filepath.ToSlash(r)
}

// revisions of lp, newest first (none without history).
func (h vaultHistory) revisions(lp string) []string {
	if h.repo == "" {
		return nil
	}
	revs, err := git.FileRevisions(h.repo, h.rel(lp))
	if err != nil {
		return nil
	}
	return revs
}

func (h vaultHistory) show(rev, lp string) ([]byte, error) {
	return git.ShowFile(h.repo, rev, h.rel(lp))
}

func projectPrefix(project string) string {
	if project == "" {
		return ""
	}
	return project + "/"
}

func wrapLP(project, env, id string) string {
	return projectPrefix(project) + "wrapped_keys/" + env + "/" + id + ".json"
}

// recoverOldKeys opens this machine's own wrap of env at every revision
// in history, newest first, until every wanted key ID is found: only
// content that verifies (Signed.OpenOldWrap: member signature by a key its
// signer had, env_sig by the environment key of the key ID it names) and
// whose unwrapped key has that key ID is used. skipped counts revisions
// that failed.
func recoverOldKeys(psc *signedCtx, h vaultHistory, env, self string, ck hybrid.ClassicalKey, pq hybrid.PQKey, want map[string]bool) (map[string][]byte, int) {
	out := map[string][]byte{}
	skipped := 0
	for _, rev := range h.revisions(wrapLP(psc.sv.Project, env, self)) {
		if len(out) == len(want) {
			break
		}
		data, err := h.show(rev, wrapLP(psc.sv.Project, env, self))
		if err != nil {
			continue
		}
		keyID, err := psc.sv.CheckOldWrap(env, self, data)
		if err != nil {
			skipped++
			continue
		}
		if !want[keyID] || out[keyID] != nil {
			continue
		}
		mk, err := psc.sv.OpenOldWrap(env, self, data, ck, pq)
		if err != nil {
			skipped++
			continue
		}
		out[keyID] = mk
	}
	return out, skipped
}

// confirmedHolders lists the machines whose wrap of env held keyID at some
// revision in history (verified like recoverOldKeys, no keys needed):
// spec 9 "verify says which machines could". Without history the core's
// estimate is returned.
func confirmedHolders(psc *signedCtx, h vaultHistory, env, keyID string, estimate []string) []string {
	if h.repo == "" {
		return estimate
	}
	ids := map[string]bool{}
	for _, id := range estimate {
		ids[id] = true
	}
	for id := range psc.sv.State.Machines {
		ids[id] = true
	}
	if ents, err := os.ReadDir(filepath.Join(psc.sv.WrappedKeysDir, env)); err == nil {
		for _, e := range ents {
			if id, ok := strings.CutSuffix(e.Name(), ".json"); ok {
				ids[id] = true
			}
		}
	}
	var out []string
	for id := range ids {
		for _, rev := range h.revisions(wrapLP(psc.sv.Project, env, id)) {
			data, err := h.show(rev, wrapLP(psc.sv.Project, env, id))
			if err != nil {
				continue
			}
			if k, err := psc.sv.CheckOldWrap(env, id, data); err == nil && k == keyID {
				out = append(out, id)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// rotatedAfterRemoval confirms from history whether env's key moved away
// from keyID after a machine with access was removed: at the commit that
// rotated away from keyID, a removal record listing env exists, or the
// parent commit's rotation-pending/<env>.json lists a removal. Without
// history (or when that commit is not found) the core's conservative
// estimate is used.
func rotatedAfterRemoval(psc *signedCtx, h vaultHistory, env, keyID string) bool {
	estimate, _ := psc.sv.RotatedAfterRemoval(env, keyID)
	if h.repo == "" {
		return estimate
	}
	kiLP := projectPrefix(psc.sv.Project) + model.KeyInfoDir + "/" + env + ".json"
	revs := h.revisions(kiLP)
	rotation := ""
	for i := len(revs) - 1; i >= 0; i-- { // oldest first
		data, err := h.show(revs[i], kiLP)
		if err != nil {
			continue
		}
		var ki struct {
			KeyID   string `json:"key_id"`
			History []struct {
				KeyID string `json:"key_id"`
			} `json:"history"`
		}
		if json.Unmarshal(data, &ki) != nil || ki.KeyID == keyID {
			continue
		}
		for _, x := range ki.History {
			if x.KeyID == keyID {
				rotation = revs[i]
			}
		}
		if rotation != "" {
			break
		}
	}
	if rotation == "" {
		return estimate
	}
	label := psc.sv.Label(env)
	files, _ := git.TreeFiles(h.repo, rotation, h.rel(members.Dir))
	for _, f := range files {
		if !strings.HasPrefix(filepath.Base(f), "removal-") {
			continue
		}
		data, err := git.ShowFile(h.repo, rotation, f)
		if err != nil {
			continue
		}
		var rm struct {
			Access []string `json:"access"`
		}
		if json.Unmarshal(data, &rm) == nil {
			for _, l := range rm.Access {
				if l == label {
					return true
				}
			}
		}
	}
	pLP := projectPrefix(psc.sv.Project) + model.PendingDir + "/" + env + ".json"
	if data, err := h.show(rotation+"^", pLP); err == nil {
		var p struct {
			Removed []json.RawMessage `json:"removed"`
		}
		if json.Unmarshal(data, &p) == nil && len(p.Removed) > 0 {
			return true
		}
	}
	return false
}

// signedEnvs lists sc's projects with their environments (keyinfo/ files).
func signedEnvs(sc *signedCtx) (map[string][]string, error) {
	projects := []string{""}
	if vault.IsGlobalMode(sc.vaultPath) {
		projects = orgProjects(sc.vaultPath)
	}
	out := map[string][]string{}
	for _, p := range projects {
		dir := filepath.Join(filepath.Dir(vault.GetVaultPaths(sc.vaultPath, p).Secrets), model.KeyInfoDir)
		ents, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, e := range ents {
			if env, ok := strings.CutSuffix(e.Name(), ".json"); ok && !e.IsDir() {
				out[p] = append(out[p], env)
			}
		}
	}
	return out, nil
}

// verifySigned is `vault verify [--fix]` on a signed vault.
func verifySigned(sc *signedCtx, fix, yes bool) (err error) {
	ui.Section("Verifying Signed Vault")
	ui.Info(fmt.Sprintf("Vault ID: %s", sc.sv.VaultID))
	if err := vault.EnsurePrivateKeysNotInGit(sc.vaultPath); err != nil {
		return fmt.Errorf("private key security issue: %w", err)
	}
	problems, err := sc.sv.VerifyAll()
	if err != nil {
		return err
	}
	h, err := historyOf(sc)
	if err != nil {
		return err
	}
	byKind := map[vaultops.ProblemKind][]vaultops.Problem{}
	unverified := 0
	for _, p := range problems {
		byKind[p.Kind] = append(byKind[p.Kind], p)
		if p.Kind == vaultops.ProblemUnverified {
			unverified++
		}
	}
	titles := []struct {
		kind  vaultops.ProblemKind
		title string
	}{
		{vaultops.ProblemUnverified, "Not verified (never used)"},
		{vaultops.ProblemStaleKey, "Encrypted with an older key"},
		{vaultops.ProblemPendingMember, "Pending members (vouch with 'pqvolt machine vouch <id>')"},
		{vaultops.ProblemIgnoredRecord, "Membership records not used"},
	}
	for _, t := range titles {
		ps := byKind[t.kind]
		if len(ps) == 0 {
			continue
		}
		fmt.Printf("\n%s (%d):\n", t.title, len(ps))
		for _, p := range ps {
			path := p.Path
			if path == "" {
				path = "(membership)"
			}
			fmt.Printf("  %s: %s\n", path, p.Reason)
		}
	}

	// Stale secrets, with the machines that held their key (from history).
	envs, err := signedEnvs(sc)
	if err != nil {
		return err
	}
	type staleItem struct {
		psc   *signedCtx
		s     vaultops.StaleSecret
		label string
	}
	var stale []staleItem
	var projects []string
	for p := range envs {
		projects = append(projects, p)
	}
	sort.Strings(projects)
	for _, p := range projects {
		psc, err := sc.forProject(p)
		if err != nil {
			return err
		}
		for _, env := range envs[p] {
			ss, err := psc.sv.StaleSecrets(env)
			if err != nil {
				continue // the environment itself does not verify: reported above
			}
			for _, s := range ss {
				stale = append(stale, staleItem{psc, s, psc.sv.Label(env)})
			}
		}
	}
	if len(stale) > 0 {
		fmt.Println()
		for _, it := range stale {
			holders := confirmedHolders(it.psc, h, it.s.Env, it.s.KeyID, it.s.Holders)
			fmt.Printf("  %s: key %s. Can be repaired by: %s\n", it.s.Path, shortID(it.s.KeyID), orNone(holders))
		}
	}

	if !fix {
		fmt.Println()
		if unverified > 0 {
			ui.Error("Vault has files that do not verify (they are never used)")
			return fmt.Errorf("vault verification failed: %d file(s) do not verify", unverified)
		}
		if len(problems) > 0 {
			if len(stale) > 0 {
				ui.Info("Repair with 'pqvolt vault verify --fix' on a machine that held the older key.")
			}
			ui.Success("Every file verifies; see the notes above")
		} else {
			ui.Success("Vault is healthy - every signature verifies")
		}
		return sc.sv.Commit(sc.trustPath)
	}

	// --fix
	if len(stale) == 0 {
		ui.Success("Nothing to repair")
		if unverified > 0 {
			return fmt.Errorf("vault verification failed: %d file(s) do not verify", unverified)
		}
		return nil
	}
	if h.repo == "" {
		return errors.New("vault verify --fix needs the vault's git history: this vault is not in a git repository")
	}
	self := selfID()
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}
	type repair struct {
		item staleItem
		old  []byte
	}
	var repairs []repair
	var cannot []string
	recovered := map[string]map[string][]byte{} // label -> key ID -> key
	defer func() {
		for _, m := range recovered {
			for _, k := range m {
				crypto.ZeroBytes(k)
			}
		}
	}()
	for _, it := range stale {
		keys := recovered[it.label]
		if keys == nil || keys[it.s.KeyID] == nil {
			want := map[string]bool{}
			for _, o := range stale {
				if o.label == it.label {
					want[o.s.KeyID] = true
				}
			}
			got, skipped := recoverOldKeys(it.psc, h, it.s.Env, self, ck, pq, want)
			if skipped > 0 {
				ui.Warning("%s", fmt.Sprintf("%s: skipped %d version(s) of this machine's wrap in history that do not verify", it.label, skipped))
			}
			recovered[it.label] = got
			keys = got
		}
		if mk := keys[it.s.KeyID]; mk != nil {
			repairs = append(repairs, repair{it, mk})
			continue
		}
		holders := confirmedHolders(it.psc, h, it.s.Env, it.s.KeyID, it.s.Holders)
		cannot = append(cannot, fmt.Sprintf("cannot repair %s: this machine never held key %s; machines that did: %s", it.s.Key, shortID(it.s.KeyID), orNone(holders)))
	}
	for _, c := range cannot {
		ui.Warning("%s", c)
	}
	if len(repairs) == 0 {
		return fmt.Errorf("no secret could be repaired on this machine (%d)", len(cannot))
	}
	fmt.Println("\nTo repair:")
	for _, r := range repairs {
		fmt.Printf("  %s (key %s)\n", r.item.s.Path, shortID(r.item.s.KeyID))
	}
	if !yes && !askYesNo(fmt.Sprintf("Repair %d secrets? [y/N]: ", len(repairs))) {
		ui.Warning("Aborted")
		return errAborted("nothing repaired")
	}
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	var ws []vaultops.SignedWrite
	var warnings []string
	current := map[string][]byte{}
	defer func() {
		for _, k := range current {
			crypto.ZeroBytes(k)
		}
	}()
	for _, r := range repairs {
		it := r.item
		cur := current[it.label]
		if cur == nil {
			if cur, err = it.psc.sv.Unwrap(it.s.Env, self, ck, pq); err != nil {
				return fmt.Errorf("%s: %w", it.label, err)
			}
			current[it.label] = cur
		}
		w, err := it.psc.sv.RepairSecret(it.s.Env, it.s.Key, r.old, cur, signer)
		if err != nil {
			return err
		}
		ws = append(ws, w)
		if rotatedAfterRemoval(it.psc, h, it.s.Env, it.s.KeyID) {
			warnings = append(warnings, fmt.Sprintf("Warning: %s was readable by a machine removed before the rotation; consider changing its value.", it.s.Key))
		}
	}
	var cp *git.Checkpoint
	global := vault.IsGlobalMode(sc.vaultPath)
	repoPath := ""
	if global {
		repoPath = vault.GetRepoPathFromVault(sc.vaultPath)
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				if rerr := cp.Rollback(); rerr != nil {
					err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
				}
			}
		}()
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		return err
	}
	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Repair %d secrets encrypted with an older key", len(ws))
		if err := git.CommitAndPush(repoPath, msg, signedCommitPaths(repoPath, projects...)...); err != nil {
			return fmt.Errorf("failed to commit and push the repair (nothing changed): %w", err)
		}
	}
	if err := sc.commit(); err != nil {
		return err
	}
	ui.Success("%s", fmt.Sprintf("Repaired %d secret(s)", len(ws)))
	for _, w := range warnings {
		fmt.Println(w)
	}
	if len(cannot) > 0 {
		return fmt.Errorf("%d secret(s) could not be repaired on this machine", len(cannot))
	}
	if unverified > 0 {
		return fmt.Errorf("vault verification failed: %d file(s) do not verify", unverified)
	}
	return nil
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func orNone(ids []string) string {
	if len(ids) == 0 {
		return "(none found)"
	}
	return strings.Join(ids, ", ")
}
