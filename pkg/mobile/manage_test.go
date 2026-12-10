package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// --- new project / environment ----------------------------------------------

func TestNormalizeProjectName(t *testing.T) {
	for in, want := range map[string]string{
		"MyProject":        "myproject",
		"my project":       "my-project",
		"My Cool Project!": "my-cool-project",
		"@org/project":     "org-project",
		"a_b-c":            "a_b-c",
		"  x  ":            "x",
		"../etc":           "etc",
		"Übung":            "bung",
	} {
		if got, err := NormalizeProjectName(in); err != nil || got != want {
			t.Errorf("%q: %q %v (want %q)", in, got, err, want)
		}
	}
	for _, in := range []string{"", "  ", "!!!", "..", "machines", "Machines"} {
		if got, err := NormalizeProjectName(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestValidateEnvironmentName(t *testing.T) {
	for _, ok := range []string{"default", "prod", "staging-eu", "Prod_2", "dev.local", "ünïcode", strings.Repeat("e", 64)} {
		if err := ValidateEnvironmentName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " prod", "prod ", ".hidden", "..", "a/b", `a\b`, "a\x00b", "a\nb", "a\tb",
		strings.Repeat("e", 65), "\xff"} {
		if err := ValidateEnvironmentName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func readWrap(t *testing.T, p string) *model.WrappedKeyV2 {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	v1, v2, err := model.ParseWrapped(b)
	if err != nil || v1 != nil || v2 == nil || v2.IsClassical() {
		t.Fatalf("not a hybrid wrap: %s %v", b, err)
	}
	return v2
}

func TestCreateEnvironmentOrgVault(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	e.phone.Lock()
	if err := e.phone.CreateEnvironment(e.phID, "demo", "staging", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	dir := e.phone.repoDir(e.phID)
	readWrap(t, filepath.Join(dir, "demo", "wrapped_keys", "staging", pi.id+".json"))
	if ws, _ := os.ReadDir(filepath.Join(dir, "demo", "wrapped_keys", "staging")); len(ws) != 1 {
		t.Fatalf("wraps for %d machines, want only this device", len(ws))
	}
	// unlocked at once with the new key: secrets can be added
	if err := e.phone.Put(e.phID, "demo", "staging", "DB", "pw"); err != nil {
		t.Fatal(err)
	}
	if envs := js(t)(e.phone.ListEnvs(e.phID, "demo")); strings.Join(envs, ",") != "default,staging" {
		t.Fatalf("envs %v", envs)
	}
	// still exactly one environment's worth of key: the other env is untouched and locked
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("default: %v", err)
	}
	if err := e.phone.Push(e.phID, "new env"); err != nil {
		t.Fatal(err)
	}
	// a fresh install of the phone unlocks it from git; the laptop has no access
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	if err := c.Unlock(id, "demo", "staging", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Reveal(id, "demo", "staging", "DB"); err != nil || v != "pw" {
		t.Fatalf("%q %v", v, err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Unlock(e.lapID, "demo", "staging", "laptop", e.lapI.ck, e.lapI.s, e.lapI.blob); err == nil {
		t.Fatal("laptop unlocked an env it was never granted")
	}
	// the usual grant path works on it (standard layout)
	if err := c.Grant(id, "demo", "staging", "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := c.Push(id, "grant laptop"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Unlock(e.lapID, "demo", "staging", "laptop", e.lapI.ck, e.lapI.s, e.lapI.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "staging", "DB"); err != nil || v != "pw" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestCreateProjectOrgVault(t *testing.T) {
	e := setupOrg(t, false) // joined, granted nowhere: creating needs no grant
	pi := e.phoneI
	if err := e.phone.CreateEnvironment(e.phID, "web-app", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if ps := js(t)(e.phone.ListProjects(e.phID)); strings.Join(ps, ",") != "demo,web-app" {
		t.Fatalf("projects %v", ps)
	}
	if err := e.phone.Put(e.phID, "web-app", "default", "K", "v"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "new project"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, e.url)
	w := readWrap(t, filepath.Join(obs, "web-app", "wrapped_keys", "default", pi.id+".json"))
	if w.GrantedBy != pi.id {
		t.Fatalf("granted_by %q", w.GrantedBy)
	}
	if _, err := os.Stat(filepath.Join(obs, "web-app", "secrets", "default", "K.enc.json")); err != nil {
		t.Fatal(err)
	}
}

func TestCreateEnvironmentProjectVault(t *testing.T) {
	li, lm := laptop(t)
	url := newRemote(t, "proj", func(d string) { seedVault(t, d, true, lm) })
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CreateEnvironment(id, "", "prod", li.id, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(id, "", "prod", "K", "v"); err != nil {
		t.Fatal(err)
	}
	if err := c.Push(id, "prod"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, url)
	// the CLI's (upstream) layout: .nvolt/.nvolt/wrapped_keys/<env>/
	readWrap(t, filepath.Join(obs, ".nvolt", ".nvolt", "wrapped_keys", "prod", "laptop.json"))
	if err := c.CreateEnvironment(id, "demo", "x", li.id, li.ck, li.s, li.blob); err == nil {
		t.Fatal("project vault accepted a project")
	}
}

// plantPQ replaces the phone record's ML-KEM key in the remote (an attacker
// with push access) and syncs the phone.
func plantPQ(t *testing.T, e *orgEnv) {
	t.Helper()
	_, other := machineKeys(t, "other", true)
	dir := e.lap.repoDir(e.lapID)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "machines", e.phoneI.id+".json")
	var m types.MachineInfo
	b, _ := os.ReadFile(p)
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m.PQ = other.PQ
	writeJSON(t, p, &m)
	if err := e.lap.Push(e.lapID, "plant"); err != nil {
		t.Fatal(err)
	}
}

func TestCreateEnvironmentRefusalsWriteNothing(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	dir := e.phone.repoDir(e.phID)
	before := snapshotClone(t, dir)
	for _, tc := range []struct {
		project, env, want string
	}{
		{"demo", "default", "already exists"},
		{"Demo App", "default", "invalid project name"},
		{"machines", "default", "reserved"},
		{"", "default", "project is required"},
		{"demo", "", "required"},
		{"demo", "../x", "cannot"},
		{"demo", ".x", "cannot start"},
	} {
		err := e.phone.CreateEnvironment(e.phID, tc.project, tc.env, pi.id, pi.ck, pi.s, pi.blob)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s/%s: %v (want %q)", tc.project, tc.env, err, tc.want)
		}
	}
	// not this device's record / not joined / wrong sealer
	if err := e.phone.CreateEnvironment(e.phID, "demo", "n1", "laptop", pi.ck, pi.s, pi.blob); err == nil || !strings.Contains(err.Error(), "another device key") {
		t.Errorf("laptop's record: %v", err)
	}
	if err := e.phone.CreateEnvironment(e.phID, "demo", "n2", "nobody", pi.ck, pi.s, pi.blob); err == nil || !strings.Contains(err.Error(), "join it first") {
		t.Errorf("unknown machine: %v", err)
	}
	if err := e.phone.CreateEnvironment(e.phID, "demo", "n3", pi.id, pi.ck, softSealer(t), pi.blob); err == nil {
		t.Error("wrong sealer accepted")
	}
	after := snapshotClone(t, dir)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}

// A record whose ML-KEM key was replaced in git never gets a new master key.
func TestCreateEnvironmentRefusesPlantedRecord(t *testing.T) {
	e := setupOrg(t, true)
	plantPQ(t, e)
	pi := e.phoneI
	err := e.phone.CreateEnvironment(e.phID, "demo", "evil", pi.id, pi.ck, pi.s, pi.blob)
	if err == nil || !strings.Contains(err.Error(), "another post-quantum key") {
		t.Fatalf("planted record: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.phone.repoDir(e.phID), "demo", "wrapped_keys", "evil")); !os.IsNotExist(err) {
		t.Fatal("wrap dir written for a planted record")
	}
}

// --- rotate -------------------------------------------------------------------

func keyVersion(t *testing.T, dir, project string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, project, "keyinfo.json"))
	if errors.Is(err, os.ErrNotExist) {
		return 1
	}
	var ki types.KeyInfo
	if err := json.Unmarshal(b, &ki); err != nil {
		t.Fatal(err)
	}
	return ki.Version
}

func TestRotateClearsPending(t *testing.T) {
	e, x1 := setupRevoke(t)
	if err := e.phone.Revoke(e.phID, "demo", "default", `["x1"]`, false); err != nil {
		t.Fatal(err)
	}
	if p := rotationPending(t, e.phone, e.phID); !p.Pending {
		t.Fatal("no pending after revoke without rotation")
	}
	dir := e.phone.repoDir(e.phID)
	wrapBefore, _ := os.ReadFile(filepath.Join(dir, "demo", "wrapped_keys", "default", "laptop.json"))
	if err := e.phone.Rotate(e.phID, "demo", "default"); err != nil {
		t.Fatal(err)
	}
	if p := rotationPending(t, e.phone, e.phID); p.Pending {
		t.Fatalf("pending after rotate %+v", p)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal with the new key: %q %v", v, err)
	}
	wrapAfter, _ := os.ReadFile(filepath.Join(dir, "demo", "wrapped_keys", "default", "laptop.json"))
	if string(wrapBefore) == string(wrapAfter) {
		t.Fatal("laptop's wrap not replaced")
	}
	if n := keyVersion(t, dir, "demo"); n != 2 {
		t.Fatalf("keyinfo version %d", n)
	}
	if err := e.phone.Push(e.phID, "rotate"); err != nil {
		t.Fatal(err)
	}
	// the access list is unchanged: the laptop unlocks the new key, x1 (revoked) cannot
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Unlock(e.lapID, "demo", "default", "laptop", e.lapI.ck, e.lapI.s, e.lapI.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("%q %v", v, err)
	}
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	if err := c.Unlock(id, "demo", "default", "x1", x1.ck, x1.s, x1.blob); err == nil {
		t.Fatal("revoked machine unlocked after rotation")
	}
}

func TestRotateKeepsAccessList(t *testing.T) {
	e, x1 := setupRevoke(t)
	if err := e.phone.Rotate(e.phID, "demo", "default"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "rotate"); err != nil {
		t.Fatal(err)
	}
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	if err := c.Unlock(id, "demo", "default", "x1", x1.ck, x1.s, x1.blob); err != nil {
		t.Fatalf("x1 lost access in a plain rotation: %v", err)
	}
}

func TestRotateLockedAndBadNames(t *testing.T) {
	e := setupOrg(t, true)
	e.phone.Lock()
	dir := e.phone.repoDir(e.phID)
	before := snapshotClone(t, dir)
	if err := e.phone.Rotate(e.phID, "demo", "default"); !errors.Is(err, errLocked) {
		t.Fatalf("locked: %v", err)
	}
	if err := e.phone.Rotate(e.phID, "demo", "../x"); err == nil {
		t.Fatal("bad env accepted")
	}
	if len(snapshotClone(t, dir)) != len(before) {
		t.Fatal("files changed")
	}
}

// --- remove machine -----------------------------------------------------------

type rmPlan struct {
	MachineID string `json:"machine_id"`
	Hostname  string `json:"hostname"`
	Envs      []struct {
		Project    string `json:"project"`
		Env        string `json:"env"`
		Label      string `json:"label"`
		LastHolder bool   `json:"last_holder"`
		CanRotate  bool   `json:"can_rotate"`
	} `json:"envs"`
	CanRemove    bool   `json:"can_remove"`
	Reason       string `json:"reason"`
	CanRotate    bool   `json:"can_rotate"`
	RotateReason string `json:"rotate_reason"`
	Managed      bool   `json:"managed"`
}

func removalPlanOf(t *testing.T, c *Client, repoID, machineID, self string) rmPlan {
	t.Helper()
	s, err := c.RemoveMachinePlan(repoID, machineID, self)
	if err != nil {
		t.Fatal(err)
	}
	var p rmPlan
	if err := json.Unmarshal([]byte(s), &p); err != nil || p.Envs == nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}

func labels(p rmPlan) string {
	var out []string
	for _, e := range p.Envs {
		out = append(out, e.Label)
	}
	return strings.Join(out, ",")
}

// setupRemove: setupRevoke plus a second env demo/prod (created by the phone)
// and a project "web" (created by the phone), both granted to x1, pushed.
func setupRemove(t *testing.T) (*orgEnv, *identity) {
	t.Helper()
	e, x1 := setupRevoke(t)
	pi := e.phoneI
	for _, pe := range [][2]string{{"demo", "prod"}, {"web", "default"}} {
		if err := e.phone.CreateEnvironment(e.phID, pe[0], pe[1], pi.id, pi.ck, pi.s, pi.blob); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Put(e.phID, pe[0], pe[1], "S", pe[0]+"-"+pe[1]); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Grant(e.phID, pe[0], pe[1], "x1"); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Grant(e.phID, pe[0], pe[1], "laptop"); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.phone.Push(e.phID, "envs for x1"); err != nil {
		t.Fatal(err)
	}
	return e, x1
}

func TestRemoveMachineWithRotation(t *testing.T) {
	e, x1 := setupRemove(t)
	pi := e.phoneI
	p := removalPlanOf(t, e.phone, e.phID, "x1", pi.id)
	if !p.CanRemove || !p.CanRotate || !p.Managed || labels(p) != "demo/default,demo/prod,web/default" || p.Hostname != "x1-host" {
		t.Fatalf("plan %+v", p)
	}
	// locked everywhere: one unseal for all three environments
	e.phone.Lock()
	var unseals atomic.Int32
	hook := sealerHook{pi.s, func() { unseals.Add(1) }}
	before := commitCount(t, fresh(t, e.url))
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, true, pi.ck, hook, pi.blob); err != nil {
		t.Fatal(err)
	}
	if n := unseals.Load(); n != 1 {
		t.Fatalf("%d unseals, want 1", n)
	}
	// the phone keeps all three unlocked with the new keys
	for _, pe := range [][3]string{{"demo", "default", "v1"}, {"demo", "prod", "demo-prod"}, {"web", "default", "web-default"}} {
		if v, err := e.phone.Reveal(e.phID, pe[0], pe[1], map[bool]string{true: "API_KEY", false: "S"}[pe[0] == "demo" && pe[1] == "default"]); err != nil || v != pe[2] {
			t.Fatalf("%s/%s: %q %v", pe[0], pe[1], v, err)
		}
	}
	if err := e.phone.Push(e.phID, "remove x1"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, e.url)
	if n := commitCount(t, obs); n != before+1 {
		t.Fatalf("want one commit, %d -> %d", before, n)
	}
	if _, err := os.Stat(filepath.Join(obs, "machines", "x1.json")); !os.IsNotExist(err) {
		t.Fatal("machine record kept")
	}
	if ws, _ := wrapsFor(obs, "x1"); len(ws) != 0 {
		t.Fatalf("wraps kept: %v", ws)
	}
	if keyVersion(t, obs, "demo") != 2 || keyVersion(t, obs, "web") != 2 {
		t.Fatal("not rotated once per project")
	}
	// the laptop (still granted) reads the rotated keys; nothing pending
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	li := e.lapI
	for _, pe := range [][2]string{{"demo", "default"}, {"demo", "prod"}, {"web", "default"}} {
		if err := c.Unlock(id, pe[0], pe[1], "laptop", li.ck, li.s, li.blob); err != nil {
			t.Fatalf("%v: %v", pe, err)
		}
		if s, _ := c.RotationPending(id, pe[0], pe[1]); strings.Contains(s, "x1") {
			t.Fatalf("%v pending %s", pe, s)
		}
	}
	_ = x1
}

func TestRemoveMachineUsesUnlockedKeysWithoutPrompt(t *testing.T) {
	e, _ := setupRemove(t)
	pi := e.phoneI
	// all three are unlocked (setupRemove created/used them): no unseal at all
	var unseals atomic.Int32
	hook := sealerHook{pi.s, func() { unseals.Add(1) }}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, true, pi.ck, hook, pi.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 0 {
		t.Fatalf("%d unseals with every env unlocked", unseals.Load())
	}
}

func TestRemoveMachineWithoutRotation(t *testing.T) {
	e, x1 := setupRemove(t)
	pi := e.phoneI
	e.phone.Lock()
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, false, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "remove x1 (no rotation)"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, e.url)
	if _, err := os.Stat(filepath.Join(obs, "machines", "x1.json")); !os.IsNotExist(err) {
		t.Fatal("machine record kept")
	}
	if ws, _ := wrapsFor(obs, "x1"); len(ws) != 0 {
		t.Fatalf("wraps kept: %v", ws)
	}
	if keyVersion(t, obs, "demo") != 1 {
		t.Fatal("rotated although rotate=false")
	}
	for _, pe := range [][2]string{{"demo", "default"}, {"demo", "prod"}, {"web", "default"}} {
		s, err := e.phone.RotationPending(e.phID, pe[0], pe[1])
		if err != nil || !strings.Contains(s, `"machine_id":"x1"`) || !strings.Contains(s, `"removed_by":"`+pi.id+`"`) {
			t.Fatalf("%v pending %s %v", pe, s, err)
		}
	}
	// Rotate clears one environment's entry
	if err := e.phone.Unlock(e.phID, "demo", "prod", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Rotate(e.phID, "demo", "prod"); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.phone.RotationPending(e.phID, "demo", "prod"); strings.Contains(s, "x1") {
		t.Fatalf("pending after rotate %s", s)
	}
	_ = x1
}

func TestRemoveMachineRefusals(t *testing.T) {
	e, _ := setupRevoke(t)
	pi := e.phoneI
	li := e.lapI
	// laptop creates demo/lap (only it) and demo/lx (it and x1; not the phone)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"lap", "lx"} {
		if err := e.lap.CreateEnvironment(e.lapID, "demo", env, "laptop", li.ck, li.s, li.blob); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.lap.Grant(e.lapID, "demo", "lx", "x1"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "lap envs"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	// self
	if p := removalPlanOf(t, e.phone, e.phID, pi.id, pi.id); p.CanRemove || !strings.Contains(p.Reason, "own machine") {
		t.Fatalf("self %+v", p)
	}
	// last holder of demo/lap
	p := removalPlanOf(t, e.phone, e.phID, "laptop", pi.id)
	if p.CanRemove || !strings.Contains(p.Reason, "demo/lap") || strings.Contains(p.Reason, "demo/lx") {
		t.Fatalf("last holder %+v", p)
	}
	// x1 is on demo/lx where the phone has no access: only without rotation
	p = removalPlanOf(t, e.phone, e.phID, "x1", pi.id)
	if !p.CanRemove || p.CanRotate || !strings.Contains(p.RotateReason, "demo/lx") {
		t.Fatalf("x1 %+v", p)
	}
	dir := e.phone.repoDir(e.phID)
	before := snapshotClone(t, dir)
	for _, tc := range []struct {
		id     string
		rotate bool
		want   string
	}{
		{pi.id, false, "own machine"},
		{"laptop", false, "no other machine"},
		{"laptop", true, "no other machine"},
		{"x1", true, "cannot rotate"},
		{"nobody", false, "not in this repo"},
		{"../x", false, "invalid"},
	} {
		err := e.phone.RemoveMachine(e.phID, tc.id, pi.id, tc.rotate, pi.ck, pi.s, pi.blob)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s rotate=%v: %v (want %q)", tc.id, tc.rotate, err, tc.want)
		}
	}
	if err := e.phone.RemoveMachine(e.phID, "x1", "", false, pi.ck, pi.s, pi.blob); err == nil {
		t.Error("no self ID accepted")
	}
	after := snapshotClone(t, dir)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
	// without rotation x1 goes
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, false, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
}

// A machine without any wrap: only its record goes; nothing to rotate.
func TestRemoveMachineWithoutWraps(t *testing.T) {
	e := setupOrg(t, true)
	_, m := machineKeys(t, "idle", true)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	v := vaultops.Vault{MachinesDir: filepath.Join(e.lap.repoDir(e.lapID), "machines")}
	if err := v.AddMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "idle"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	p := removalPlanOf(t, e.phone, e.phID, "idle", e.phoneI.id)
	if !p.CanRemove || !p.CanRotate || len(p.Envs) != 0 {
		t.Fatalf("plan %+v", p)
	}
	e.phone.Lock()
	var unseals atomic.Int32
	hook := sealerHook{e.phoneI.s, func() { unseals.Add(1) }}
	if err := e.phone.RemoveMachine(e.phID, "idle", e.phoneI.id, true, e.phoneI.ck, hook, e.phoneI.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 0 {
		t.Fatal("unsealed for a machine without wraps")
	}
	if _, err := os.Stat(filepath.Join(e.phone.repoDir(e.phID), "machines", "idle.json")); !os.IsNotExist(err) {
		t.Fatal("record kept")
	}
}
