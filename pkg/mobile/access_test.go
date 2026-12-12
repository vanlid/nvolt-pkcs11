package mobile

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

type accessRow struct {
	ID           string   `json:"id"`
	Hostname     string   `json:"hostname"`
	KeyType      string   `json:"key_type"`
	HasPQ        bool     `json:"has_pq"`
	HasAccess    bool     `json:"has_access"`
	WrapScheme   string   `json:"wrap_scheme"`
	ClassicalAlg string   `json:"classical_alg"`
	CanGrant     bool     `json:"can_grant"`
	CanRewrap    bool     `json:"can_rewrap"`
	Reason       string   `json:"reason"`
	Code         string   `json:"code"`
	Tags         []string `json:"tags"`
}

func listAccess(t *testing.T, c *Client, id string) []accessRow {
	t.Helper()
	s, err := c.ListAccess(id, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	var out []accessRow
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return out
}

// machineKeys makes an RSA machine with key material; withPQ adds an ML-KEM
// seed (sealed with a software sealer) and the pq block.
func machineKeys(t *testing.T, id string, withPQ bool) (*identity, *types.MachineInfo) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ck := rsaKey{priv}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	m := &types.MachineInfo{
		ID: id, Hostname: id + "-host", KeyType: "rsa", CreatedAt: time.Now().UTC(),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
	}
	ident := &identity{id: id, ck: ck}
	if withPQ {
		seed, _ := hybrid.GenerateMLKEMSeed()
		_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		ident.s = softSealer(t)
		if ident.blob, err = seal.SealSeed(ident.s, seed); err != nil {
			t.Fatal(err)
		}
		m.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek), Sealer: ident.s.Name()}
	}
	return ident, m
}

func writeJSON(t *testing.T, p string, v any) {
	t.Helper()
	b, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// accessEnv extends setupOrg (laptop + phone, both v2-granted) on the remote:
//   - rsa1: RSA without pq, no access (grantable under policy v1)
//   - p256old: p256 without pq, no access (never grantable)
//   - v1pq: RSA+pq machine holding a v1 wrap (granted before its upgrade)
//   - ghost: a stale wrap file of an unregistered machine
type accessEnv struct {
	*orgEnv
	v1pq *identity
}

func setupAccess(t *testing.T) *accessEnv {
	t.Helper()
	e := setupOrg(t, true)
	dir := e.lap.repoDir(e.lapID)
	v := vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"),
		WrappedKeysDir: filepath.Join(dir, "demo", "wrapped_keys"),
		SecretsDir:     filepath.Join(dir, "demo", "secrets"), Project: "demo"}
	_, rsa1 := machineKeys(t, "rsa1", false)
	if err := v.AddMachine(rsa1); err != nil {
		t.Fatal(err)
	}
	p256old := &types.MachineInfo{ID: "p256old", Hostname: "old", KeyType: "p256", PublicKey: "x"}
	writeJSON(t, filepath.Join(v.MachinesDir, "p256old.json"), p256old)

	// v1pq: wrapped v1 while it had no pq block, then upgraded
	ident, v1pq := machineKeys(t, "v1pq", true)
	pq := v1pq.PQ
	v1pq.PQ = nil
	if err := v.AddMachine(v1pq); err != nil {
		t.Fatal(err)
	}
	mk, _, err := e.lap.masterKey(e.lapID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.WrapFor(v1pq, "default", mk, "laptop"); err != nil {
		t.Fatal(err)
	}
	v1pq.PQ = pq
	writeJSON(t, filepath.Join(v.MachinesDir, "v1pq.json"), v1pq)

	writeJSON(t, filepath.Join(v.WrappedKeysDir, "default", "ghost.json"), map[string]any{"machine_id": "ghost"})
	if err := e.lap.Push(e.lapID, "access fixtures"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	return &accessEnv{orgEnv: e, v1pq: ident}
}

func TestListAccess(t *testing.T) {
	e := setupAccess(t)
	got := listAccess(t, e.phone, e.phID)
	var ids []string
	byID := map[string]accessRow{}
	for _, r := range got {
		ids = append(ids, r.ID)
		byID[r.ID] = r
	}
	// grantable, then not grantable, then granted; by id within each group
	if strings.Join(ids, ",") != "rsa1,p256old,laptop,v1pq,wvanl-pixel-abcdef12" {
		t.Fatalf("order %v", ids)
	}
	want := map[string]accessRow{
		"rsa1":   {ID: "rsa1", Hostname: "rsa1-host", KeyType: "rsa", ClassicalAlg: "rsa-oaep-sha256", CanGrant: true},
		"laptop": {ID: "laptop", Hostname: "laptop", KeyType: "rsa", ClassicalAlg: "rsa-oaep-sha256", HasPQ: true, HasAccess: true, WrapScheme: "v2", Reason: "has access"},
		"v1pq":   {ID: "v1pq", Hostname: "v1pq-host", KeyType: "rsa", ClassicalAlg: "rsa-oaep-sha256", HasPQ: true, HasAccess: true, WrapScheme: "v1", CanRewrap: true, Reason: "has access"},
		"wvanl-pixel-abcdef12": {ID: "wvanl-pixel-abcdef12", Hostname: "Pixel", KeyType: "p256", ClassicalAlg: "p256-ecdh", HasPQ: true, HasAccess: true,
			WrapScheme: "v2", Reason: "has access"},
	}
	for id, w := range want {
		// code: the record's machine code (TestListMachinesCodes checks the values)
		if len(byID[id].Code) != hybrid.MachineCodeLen {
			t.Errorf("%s: code %q", id, byID[id].Code)
		}
		w.Code = byID[id].Code
		w.Tags = byID[id].Tags // TestMachineTags checks the values
		if !reflect.DeepEqual(byID[id], w) {
			t.Errorf("%s:\n got %+v\nwant %+v", id, byID[id], w)
		}
	}
	old := byID["p256old"]
	if old.HasAccess || old.CanGrant || old.CanRewrap || old.WrapScheme != "" || old.Reason == "" || old.KeyType != "p256" || old.Code != "" {
		t.Errorf("p256old %+v", old)
	}

	// hybrid policy: the pq-less RSA machine can no longer be granted
	dir := e.lap.repoDir(e.lapID)
	if err := model.SavePolicy(dir, model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "policy hybrid"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	got = listAccess(t, e.phone, e.phID)
	if got[0].ID != "p256old" || got[1].ID != "rsa1" {
		t.Fatalf("order under hybrid %+v", got)
	}
	if r := got[1]; r.CanGrant || r.Reason != "machine rsa1 needs `pqvolt machine upgrade` (vault policy: hybrid)" {
		t.Fatalf("rsa1 under hybrid %+v", r)
	}
	for _, r := range got {
		if r.ID == "v1pq" && !r.CanRewrap {
			t.Fatalf("v1pq under hybrid %+v", r)
		}
	}
}

func TestListAccessEmptyEnvAndErrors(t *testing.T) {
	e := setupOrg(t, false)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	s, err := e.lap.ListAccess(e.lapID, "demo", "staging")
	if err != nil {
		t.Fatal(err)
	}
	var rows []accessRow
	json.Unmarshal([]byte(s), &rows)
	if len(rows) != 2 || rows[0].ID != "laptop" || !rows[0].CanGrant || !rows[1].CanGrant || rows[1].HasAccess {
		t.Fatalf("%s", s)
	}
	if _, err := e.lap.ListAccess(e.lapID, "demo", "../x"); err == nil {
		t.Fatal("bad env accepted")
	}
	if _, err := e.lap.ListAccess("nope", "demo", "default"); err == nil {
		t.Fatal("unknown repo accepted")
	}
	// a wrap file that does not parse still means access (Grant would skip it)
	p := filepath.Join(e.lap.repoDir(e.lapID), "demo", "wrapped_keys", "default", "laptop.json")
	os.WriteFile(p, []byte("garbage"), 0o644)
	for _, r := range listAccess(t, e.lap, e.lapID) {
		if r.ID == "laptop" && (!r.HasAccess || r.WrapScheme != "" || r.CanGrant || r.CanRewrap || !strings.HasPrefix(r.Reason, "has access")) {
			t.Fatalf("garbage wrap %+v", r)
		}
	}
}

func TestRewrap(t *testing.T) {
	e := setupAccess(t)
	wrapDir := filepath.Join(e.phone.repoDir(e.phID), "demo", "wrapped_keys", "default")
	read := func(id string) []byte {
		b, err := os.ReadFile(filepath.Join(wrapDir, id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Grant stays a no-op for an already-granted machine (wrap stays v1)
	before := read("v1pq")
	if err := e.phone.Grant(e.phID, "demo", "default", "v1pq"); err != nil || !bytes.Equal(read("v1pq"), before) {
		t.Fatalf("grant on granted machine: %v", err)
	}
	// refusals
	locked := NewClient(t.TempDir(), "")
	lid, _ := locked.AddRepo(e.url)
	if err := locked.Rewrap(lid, "demo", "default", "v1pq"); !errors.Is(err, errLocked) {
		t.Fatalf("locked: %v", err)
	}
	for id, frag := range map[string]string{
		"laptop":  "already",
		"rsa1":    "no access",
		"nobody":  "not found",
		"../evil": "invalid",
	} {
		if err := e.phone.Rewrap(e.phID, "demo", "default", id); err == nil || !strings.Contains(err.Error(), frag) {
			t.Errorf("rewrap %s: %v (want %q)", id, err, frag)
		}
	}
	// rsa1 granted v1, but without a pq block it cannot be rewrapped
	if err := e.phone.Grant(e.phID, "demo", "default", "rsa1"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "rsa1"); err == nil || !strings.Contains(err.Error(), "machine upgrade") {
		t.Fatalf("rewrap pq-less: %v", err)
	}

	others := map[string][]byte{}
	for _, id := range []string{"laptop", "wvanl-pixel-abcdef12", "rsa1"} {
		others[id] = read(id)
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "v1pq"); err != nil {
		t.Fatal(err)
	}
	if v1, v2, err := model.ParseWrapped(read("v1pq")); err != nil || v1 != nil || v2 == nil || v2.GrantedBy != e.phoneI.id {
		t.Fatalf("not v2: %v", err)
	}
	for id, b := range others {
		if !bytes.Equal(read(id), b) {
			t.Errorf("rewrap touched %s", id)
		}
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if r.ID == "v1pq" && (r.WrapScheme != "v2" || r.CanRewrap) {
			t.Fatalf("after rewrap %+v", r)
		}
		if r.ID == "rsa1" && (r.WrapScheme != "v1" || r.CanRewrap || !r.HasAccess) {
			t.Fatalf("pq-less v1 wrap %+v", r)
		}
	}
	if err := e.phone.Push(e.phID, "rewrap v1pq"); err != nil {
		t.Fatal(err)
	}

	// v1pq unlocks the published v2 wrap with its seed; a wrong seed fails
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := machineKeys(t, "v1pq", true)
	if err := c.Unlock(id, "demo", "default", "v1pq", e.v1pq.ck, other.s, other.blob); err == nil {
		t.Fatal("v2 wrap unlocked with the wrong pq seed")
	}
	if err := c.Unlock(id, "demo", "default", "v1pq", e.v1pq.ck, e.v1pq.s, e.v1pq.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Reveal(id, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("%q %v", v, err)
	}
}
