package model

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	if !IsMarker("~requires-nvolt-hybrid.json") || !IsMarker("machines/~requires-nvolt-hybrid.json") {
		t.Fatal("marker not recognised")
	}
	if IsMarker("mac-mini.json") || IsMarker("") {
		t.Fatal("false positive")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(MarkerContent), &m); err != nil || m["id"] != nil || m["public_key"] != nil {
		t.Fatal("bad marker content")
	}
}
