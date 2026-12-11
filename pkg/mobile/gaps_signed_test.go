package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	git "github.com/go-git/go-git/v5"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// The 25.3 app operations in signed vaults (S5): new environment, rotate,
// remove machine, .env import / export use the S2 signed machinery (as the
// CLI's push / rotate / machine rm); the laptop's verification of what the
// app pushed finds no problem. (Until S5 they refused signed vaults.)

func decodeJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
}

// lapUnlock unlocks env as the laptop (the vault's first member).
func lapUnlock(t *testing.T, e *signedEnv, env string) {
	t.Helper()
	li := e.lapI
	if err := e.lap.Unlock(e.lapID, e.project, env, li.id, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
}

// verifyClean checks a fresh clone of the remote with the laptop's trust
// store: every signature verifies (no problem of any kind).
func verifyClean(t *testing.T, e *signedEnv) *vaultops.Signed {
	t.Helper()
	sv, _ := laptopView(t, e)
	ps, err := sv.VerifyAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 0 {
		t.Fatalf("verification problems: %+v", ps)
	}
	return sv
}

func cleanWorktree(t *testing.T, c *Client, id string) {
	t.Helper()
	r, err := git.PlainOpen(c.repoDir(id))
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	if st, err := wt.Status(); err != nil || !st.IsClean() {
		t.Fatalf("the clone changed: %v %v", st, err)
	}
}

func TestCreateEnvironmentSigned(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutFlat, layoutNested} {
		t.Run(layout, func(t *testing.T) {
			e := setupSigned(t, layout)
			li := e.lapI
			var unseals atomic.Int32
			s := countingSealer{li.s, &unseals}
			if err := e.lap.CreateEnvironment(e.lapID, e.project, "staging", li.id, li.ck, s, li.blob); err != nil {
				t.Fatal(err)
			}
			if unseals.Load() != 1 {
				t.Fatalf("unseals = %d, want 1 (signing key opened with the same keys)", unseals.Load())
			}
			// unlocked with key and signer: a signed put works without another unseal
			if err := e.lap.Put(e.lapID, e.project, "staging", "NEW", "v-new"); err != nil {
				t.Fatal(err)
			}
			if err := e.lap.Push(e.lapID, "create staging"); err != nil {
				t.Fatal(err)
			}
			sv := verifyClean(t, e)
			if _, err := sv.EnvState("staging"); err != nil {
				t.Fatal(err)
			}
			// another client (fresh unlock) reads it
			c := NewClient(t.TempDir(), "")
			id, err := c.AddRepoWithVault(e.url, e.vaultID)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Unlock(id, e.project, "staging", li.id, li.ck, li.s, li.blob); err != nil {
				t.Fatal(err)
			}
			if v, err := c.Reveal(id, e.project, "staging", "NEW"); err != nil || v != "v-new" {
				t.Fatalf("reveal %q %v", v, err)
			}
		})
	}
}

func TestCreateEnvironmentSignedRefusals(t *testing.T) {
	e := setupSignedOrg(t)
	li := e.lapI
	err := e.lap.CreateEnvironment(e.lapID, e.project, "default", li.id, li.ck, li.s, li.blob)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing env: %v", err)
	}
	// a device that joined but is not a member yet cannot sign a new env
	pi := joinPhone(t, e)
	err = e.phone.CreateEnvironment(e.phID, e.project, "phone-env", pi.id, pi.ck, pi.s, pi.blob)
	if err == nil || !strings.Contains(err.Error(), "signed vault") {
		t.Fatalf("not-member create: %v", err)
	}
	cleanWorktree(t, e.phone, e.phID)
}

func TestRotateSigned(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	if err := e.phone.Rotate(e.phID, e.project, "default"); err != nil {
		t.Fatal(err)
	}
	// still unlocked with the new key and its signer
	if err := e.phone.Put(e.phID, e.project, "default", "AFTER", "x"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "rotate"); err != nil {
		t.Fatal(err)
	}
	sv := verifyClean(t, e)
	es, err := sv.EnvState("default")
	if err != nil {
		t.Fatal(err)
	}
	if len(es.Older) == 0 {
		t.Fatal("the key did not change")
	}
	// the laptop accepts the handover and reads with the new key
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	lapUnlock(t, e, "default")
	if v, err := e.lap.Reveal(e.lapID, e.project, "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal after rotate %q %v", v, err)
	}
}

func TestRotateSignedNeedsUnlock(t *testing.T) {
	e := setupSignedOrg(t)
	if err := e.lap.Rotate(e.lapID, e.project, "default"); !errors.Is(err, errLocked) {
		t.Fatalf("locked rotate: %v", err)
	}
	cleanWorktree(t, e.lap, e.lapID)
}

func TestRemoveMachineSignedRotates(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi) // the grant vouched: the phone is a member with a wrap
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	li := e.lapI
	var plan rmPlanJSON
	decodeJSON(t, mustStr(t)(e.lap.RemoveMachinePlan(e.lapID, pi.id, li.id)), &plan)
	if !plan.CanRemove || !plan.CanRotate || len(plan.Envs) != 1 || plan.Envs[0].Env != "default" || plan.Envs[0].LastHolder {
		t.Fatalf("plan %+v", plan)
	}
	var unseals atomic.Int32
	if err := e.lap.RemoveMachine(e.lapID, pi.id, li.id, true, li.ck, countingSealer{li.s, &unseals}, li.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 1 {
		t.Fatalf("unseals = %d", unseals.Load())
	}
	// default stays unlocked with the new key and its signer
	if err := e.lap.Put(e.lapID, e.project, "default", "AFTER", "y"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "rm phone"); err != nil {
		t.Fatal(err)
	}
	sv := verifyClean(t, e)
	if st := sv.State.StatusOf(pi.id); st != members.StatusRemoved {
		t.Fatalf("phone status %v", st)
	}
	if fileExists(filepath.Join(sv.WrappedKeysDir, "default", pi.id+".json")) {
		t.Fatal("the removed machine's wrap is still there")
	}
	if fileExists(filepath.Join(sv.MachinesDir, pi.id+".json")) {
		t.Fatal("the removed machine's file is still there")
	}
	if es, _ := sv.EnvState("default"); len(es.Older) == 0 {
		t.Fatal("not rotated")
	}
}

func TestRemoveMachineSignedPending(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	li := e.lapI
	lapUnlock(t, e, "default")
	// everything needed is unlocked: no classical key or sealer needed
	if err := e.lap.RemoveMachine(e.lapID, pi.id, li.id, false, nil, nil, li.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "rm phone, rotation pending"); err != nil {
		t.Fatal(err)
	}
	sv := verifyClean(t, e)
	if st := sv.State.StatusOf(pi.id); st != members.StatusRemoved {
		t.Fatalf("phone status %v", st)
	}
	pend, err := sv.RotationPending("default")
	if err != nil || len(pend) != 1 || pend[0].MachineID != pi.id || pend[0].RemovedBy != li.id {
		t.Fatalf("pending %+v %v", pend, err)
	}
	var rp struct {
		Pending bool `json:"pending"`
	}
	decodeJSON(t, mustStr(t)(e.lap.RotationPending(e.lapID, e.project, "default")), &rp)
	if !rp.Pending {
		t.Fatal("RotationPending does not show it")
	}
	// Rotate clears it
	if err := e.lap.Rotate(e.lapID, e.project, "default"); err != nil {
		t.Fatal(err)
	}
	decodeJSON(t, mustStr(t)(e.lap.RotationPending(e.lapID, e.project, "default")), &rp)
	if rp.Pending {
		t.Fatal("rotate did not clear rotation pending")
	}
	if err := e.lap.Push(e.lapID, "rotate"); err != nil {
		t.Fatal(err)
	}
	verifyClean(t, e)
}

func TestRemoveMachineSignedNotMember(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e) // self-signed file, never vouched
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	li := e.lapI
	if err := e.lap.RemoveMachine(e.lapID, pi.id, li.id, true, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "rm stranger"); err != nil {
		t.Fatal(err)
	}
	sv := verifyClean(t, e)
	if st := sv.State.StatusOf(pi.id); st == members.StatusRemoved {
		t.Fatal("a removal record for a machine that never was a member")
	}
	if fileExists(filepath.Join(sv.MachinesDir, pi.id+".json")) {
		t.Fatal("machine file still there")
	}
}

func TestRemoveMachineSignedRefusesSelf(t *testing.T) {
	e := setupSignedOrg(t)
	li := e.lapI
	err := e.lap.RemoveMachine(e.lapID, li.id, li.id, true, li.ck, li.s, li.blob)
	if err == nil || !strings.Contains(err.Error(), "cannot remove its own machine") {
		t.Fatalf("self removal: %v", err)
	}
	cleanWorktree(t, e.lap, e.lapID)
}

func TestDotEnvSigned(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutFlat} {
		t.Run(layout, func(t *testing.T) {
			e := setupSigned(t, layout)
			text := "API_KEY=x\nNEW_ONE=\"a b\""
			var p dotEnvPreviewJSON
			decodeJSON(t, mustStr(t)(e.lap.PreviewDotEnv(e.lapID, e.project, "default", text)), &p)
			if strings.Join(p.New, ",") != "NEW_ONE" || strings.Join(p.Replace, ",") != "API_KEY" {
				t.Fatalf("preview %+v", p)
			}
			if err := e.lap.ImportDotEnv(e.lapID, e.project, "default", text); !errors.Is(err, errLocked) {
				t.Fatalf("locked import: %v", err)
			}
			lapUnlock(t, e, "default")
			if err := e.lap.ImportDotEnv(e.lapID, e.project, "default", text); err != nil {
				t.Fatal(err)
			}
			out, err := e.lap.ExportDotEnv(e.lapID, e.project, "default")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "API_KEY='x'") || !strings.Contains(out, `NEW_ONE='a b'`) {
				t.Fatalf("export %q", out)
			}
			if err := e.lap.Push(e.lapID, "import"); err != nil {
				t.Fatal(err)
			}
			verifyClean(t, e)
			// a forged secret file (another key's file copied) fails the
			// export (verified reveal), naming it
			sv, _ := signedCoreVault(e.lap.repoDir(e.lapID), layout)
			data, err := os.ReadFile(filepath.Join(sv.SecretsDir, "default", "API_KEY"+secretSuffix))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sv.SecretsDir, "default", "FORGED"+secretSuffix), data, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := e.lap.ExportDotEnv(e.lapID, e.project, "default"); err == nil || !strings.Contains(err.Error(), "FORGED") {
				t.Fatalf("export with a forged file: %v", err)
			}
		})
	}
}

// Before the vault ID is confirmed every one of them refuses with the
// confirm-first text and writes nothing.
func TestGapsOperationsNeedPinnedVault(t *testing.T) {
	e := setupSignedOrg(t)
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	li := e.lapI
	checkConfirmFirst(t, c.CreateEnvironment(id, e.project, "staging", li.id, li.ck, li.s, li.blob))
	checkConfirmFirst(t, c.Rotate(id, e.project, "default"))
	_, err = c.RemoveMachinePlan(id, "other", li.id)
	checkConfirmFirst(t, err)
	checkConfirmFirst(t, c.RemoveMachine(id, "other", li.id, false, li.ck, li.s, li.blob))
	_, err = c.PreviewDotEnv(id, e.project, "default", "A=1")
	checkConfirmFirst(t, err)
	checkConfirmFirst(t, c.ImportDotEnv(id, e.project, "default", "A=1"))
	_, err = c.ExportDotEnv(id, e.project, "default")
	checkConfirmFirst(t, err)
	cleanWorktree(t, c, id)
}
