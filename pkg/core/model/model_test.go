package model

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

const v1JSON = `{"machine_id":"m","public_key_fingerprint":"SHA256:x","wrapped_key":"AAAA","granted_by":"me","granted_at":"2025-01-02T03:04:05Z"}`

func TestParseWrappedV1NoVersion(t *testing.T) {
	v1, v2, err := ParseWrapped([]byte(v1JSON))
	if err != nil || v1 == nil || v2 != nil || v1.MachineID != "m" {
		t.Fatalf("got %v %v %v", v1, v2, err)
	}
}

func TestParseWrappedV1Explicit(t *testing.T) {
	d := `{"version":1,"future_field":{"a":1},` + v1JSON[1:]
	v1, v2, err := ParseWrapped([]byte(d))
	if err != nil || v1 == nil || v2 != nil {
		t.Fatalf("got %v %v %v", v1, v2, err)
	}
}

const v2JSON = `{"version":2,"scheme":"hybrid-v1","machine_id":"m",
"classical":{"alg":"p256-ecdh","public_key_fingerprint":"SHA256:a","ct":"AA"},
"pq":{"alg":"ml-kem-768","public_key_fingerprint":"SHA256:b","ct":"BB"},
"nonce":"CC","wrapped_key":"DD","granted_by":"me","granted_at":"2025-01-02T03:04:05Z"}`

func TestParseWrappedV2(t *testing.T) {
	v1, v2, err := ParseWrapped([]byte(v2JSON))
	if err != nil || v1 != nil || v2 == nil {
		t.Fatalf("got %v %v %v", v1, v2, err)
	}
	if v2.Classical.Alg != "p256-ecdh" || v2.PQ.CT != "BB" || v2.Nonce != "CC" || v2.GrantedAt.Year() != 2025 {
		t.Fatalf("bad %+v", v2)
	}
}

func TestParseWrappedV2MissingAlg(t *testing.T) {
	d := strings.Replace(v2JSON, `"alg":"p256-ecdh",`, "", 1)
	_, _, err := ParseWrapped([]byte(d))
	if err == nil || !strings.Contains(err.Error(), "classical.alg") {
		t.Fatalf("err=%v", err)
	}
	d = strings.Replace(v2JSON, "ml-kem-768", "kyber", 1)
	_, _, err = ParseWrapped([]byte(d))
	if err == nil || !strings.Contains(err.Error(), "pq.alg") {
		t.Fatalf("err=%v", err)
	}
	d = strings.Replace(v2JSON, "p256-ecdh", "rot13", 1)
	if _, _, err = ParseWrapped([]byte(d)); err == nil || !strings.Contains(err.Error(), "classical.alg") {
		t.Fatalf("err=%v", err)
	}
	if _, _, err = ParseWrapped([]byte(`{"version":2}`)); err == nil {
		t.Fatal("expected error")
	}
	if _, _, err = ParseWrapped([]byte(`{"version":3}`)); err == nil {
		t.Fatal("expected error for v3")
	}
	if _, _, err = ParseWrapped([]byte(`nope`)); err == nil {
		t.Fatal("expected error")
	}
}

func TestMachineInfoRoundTripKeepsOldFields(t *testing.T) {
	raw, err := os.ReadFile("testdata/machine_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var m types.MachineInfo
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(m)
	var got map[string]any
	_ = json.Unmarshal(out, &got)
	if _, ok := got["key_type"]; ok {
		t.Fatal("key_type present")
	}
	if _, ok := got["pq"]; ok {
		t.Fatal("pq present")
	}
	var pq PQInfo = types.PQInfo{Alg: "ml-kem-768"}
	m.PQ = &pq
	m.KeyType = "p256"
	out, _ = json.Marshal(m)
	if !strings.Contains(string(out), `"key_type":"p256"`) || !strings.Contains(string(out), `"pq":{"alg":"ml-kem-768"`) {
		t.Fatal(string(out))
	}
}

func TestPolicyDefaultV1(t *testing.T) {
	dir := t.TempDir()
	p, err := LoadPolicy(dir)
	if err != nil || p.MinScheme != "v1" {
		t.Fatalf("%v %v", p, err)
	}
	os.WriteFile(filepath.Join(dir, "policy.json"), []byte(`{}`), 0o644)
	if p, _ = LoadPolicy(dir); p.MinScheme != "v1" {
		t.Fatal(p)
	}
	if err := SavePolicy(dir, Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	if p, err = LoadPolicy(dir); err != nil || p.MinScheme != "hybrid" {
		t.Fatalf("%v %v", p, err)
	}
	os.WriteFile(filepath.Join(dir, "policy.json"), []byte(`{"min_scheme":"bogus"}`), 0o644)
	if _, err = LoadPolicy(dir); err == nil {
		t.Fatal("expected error on bogus scheme")
	}
	if err := SavePolicy(dir, Policy{MinScheme: "bogus"}); err == nil {
		t.Fatal("expected save error")
	}
}

func TestIsMarker(t *testing.T) {
	if !IsMarker("!requires-nvolt-hybrid.json") || !IsMarker("machines/!requires-nvolt-hybrid.json") {
		t.Fatal("marker not recognised")
	}
	if IsMarker("mac-mini.json") || IsMarker("") || IsMarker("~requires-nvolt-hybrid.json") {
		t.Fatal("false positive")
	}
}

// The marker must sort before any machine file name: machine IDs are made of
// letters, digits, '-', '_' and '.' (GenerateMachineID), all > '!'.
func TestMarkerSortsFirst(t *testing.T) {
	names := []string{"0.json", "A.json", "a.json", "-x.json", "_x.json", ".DS_Store", "m-mac-AbC1234.json", MarkerFileName}
	sort.Strings(names)
	if names[0] != MarkerFileName {
		t.Fatalf("marker sorts after %q", names[0])
	}
}

// The marker parses as a machine (old binaries list it) whose id leads from
// wrapped_keys/<env>/ back to the marker itself and whose public_key is a
// non-"PUBLIC KEY" PEM block (old binaries fail to wrap for it).
func TestMarkerContentLayouts(t *testing.T) {
	for _, tc := range []struct {
		project                bool
		machinesDir, wrappedKy string
	}{
		{false, "/v/machines", "/v/proj/wrapped_keys"},
		{true, "/r/.nvolt/machines", "/r/.nvolt/wrapped_keys"},
	} {
		var m types.MachineInfo
		b := MarkerContent(tc.project)
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("marker must parse as a machine: %v", err)
		}
		for _, env := range []string{"default", "prod"} {
			got := filepath.Join(tc.wrappedKy, env, m.ID+".json")
			if want := filepath.Join(tc.machinesDir, MarkerFileName); got != want {
				t.Fatalf("project=%v: wrap path of marker id = %s, want %s", tc.project, got, want)
			}
		}
		blk, _ := pem.Decode([]byte(m.PublicKey))
		if blk == nil || blk.Type == "PUBLIC KEY" || !strings.Contains(blk.Type, "UPGRADE NVOLT") {
			t.Fatalf("marker public_key must be a foreign PEM block, got %+v", blk)
		}
		var raw map[string]any
		if err := json.Unmarshal(b, &raw); err != nil || raw["error"] != MarkerMessage {
			t.Fatal("marker must carry the readable error message")
		}
	}
}

func TestSavePolicyAtomic(t *testing.T) {
	dir := t.TempDir()
	if err := SavePolicy(dir, Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	if err := SavePolicy(dir, Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 1 || es[0].Name() != PolicyFileName {
		t.Fatalf("want only %s, got %v", PolicyFileName, es)
	}
	if p, err := LoadPolicy(dir); err != nil || p.MinScheme != "v1" {
		t.Fatalf("%v %v", p, err)
	}
}

func TestParseWrappedV2P384(t *testing.T) {
	d := strings.Replace(v2JSON, "p256-ecdh", "p384-ecdh", 1)
	_, v2, err := ParseWrapped([]byte(d))
	if err != nil || v2 == nil || v2.Classical.Alg != AlgP384 {
		t.Fatalf("p384 v2: %v %+v", err, v2)
	}
	// only with scheme hybrid-v1 at version 2
	bad := strings.Replace(d, `"hybrid-v1"`, `"hybrid-v2"`, 1)
	if _, _, err := ParseWrapped([]byte(bad)); err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("p384 with another scheme: %v", err)
	}
	bad = strings.Replace(d, `"version":2`, `"version":3`, 1)
	if _, _, err := ParseWrapped([]byte(bad)); err == nil {
		t.Fatal("p384 at version 3 accepted")
	}
	// other curves stay unknown
	for _, ok := range []string{"p521-ecdh", "x25519"} {
		if _, _, err := ParseWrapped([]byte(strings.Replace(v2JSON, "p256-ecdh", ok, 1))); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, alg := range []string{"p224-ecdh", "ed25519", "X25519", "P384-ECDH"} {
		bad = strings.Replace(v2JSON, "p256-ecdh", alg, 1)
		if _, _, err := ParseWrapped([]byte(bad)); err == nil || !strings.Contains(err.Error(), "classical.alg") {
			t.Fatalf("%s: %v", alg, err)
		}
	}
}

const classicalJSON = `{"version":2,"scheme":"classical-v1","machine_id":"m",
"classical":{"alg":"p384-ecdh","public_key_fingerprint":"SHA256:a","ct":"AA"},
"nonce":"CC","wrapped_key":"DD","granted_by":"me","granted_at":"2025-01-02T03:04:05Z"}`

func TestParseWrappedClassical(t *testing.T) {
	_, w, err := ParseWrapped([]byte(classicalJSON))
	if err != nil || w == nil || !w.IsClassical() || w.Classical.Alg != AlgP384 || w.PQ != (AlgCT{}) {
		t.Fatalf("classical: %v %+v", err, w)
	}
	// marshals without a pq member
	b, _ := json.Marshal(w)
	if strings.Contains(string(b), `"pq"`) {
		t.Fatalf("pq member written: %s", b)
	}
	for _, alg := range []string{"p256-ecdh", "p521-ecdh", "x25519"} {
		if _, _, err := ParseWrapped([]byte(strings.Replace(classicalJSON, "p384-ecdh", alg, 1))); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
	}
	for frag, d := range map[string]string{
		"RSA without ML-KEM uses the v1 wrap": strings.Replace(classicalJSON, "p384-ecdh", "rsa-oaep-sha256", 1),
		"classical.alg":                       strings.Replace(classicalJSON, "p384-ecdh", "ed25519", 1),
		"must not have a pq part": strings.Replace(classicalJSON, `"nonce"`,
			`"pq":{"alg":"ml-kem-768","public_key_fingerprint":"x","ct":"BB"},"nonce"`, 1),
		`unsupported scheme "classical-v2"`: strings.Replace(classicalJSON, "classical-v1", "classical-v2", 1),
	} {
		if _, _, err := ParseWrapped([]byte(d)); err == nil || !strings.Contains(err.Error(), frag) {
			t.Fatalf("want %q, got %v", frag, err)
		}
	}
	// a classical file relabelled hybrid lacks the pq part
	d := strings.Replace(classicalJSON, "classical-v1", "hybrid-v1", 1)
	if _, _, err := ParseWrapped([]byte(d)); err == nil || !strings.Contains(err.Error(), "pq.alg") {
		t.Fatalf("relabelled hybrid: %v", err)
	}
	// hybrid wraps still marshal their pq member
	_, h, _ := ParseWrapped([]byte(v2JSON))
	if b, _ := json.Marshal(h); !strings.Contains(string(b), `"pq":{"alg":"ml-kem-768"`) {
		t.Fatalf("hybrid pq lost: %s", b)
	}
}
