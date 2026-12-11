package model

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/machineid"
	"github.com/iluxav/nvolt/pkg/types"
)

// The hybrid marker is byte-for-byte what earlier releases wrote (the
// signed-marker refactor must not change it).
func TestHybridMarkerBytesUnchanged(t *testing.T) {
	pemKey := `-----BEGIN NVOLT HYBRID KEYS REQUIRED - UPGRADE NVOLT-----\n-----END NVOLT HYBRID KEYS REQUIRED - UPGRADE NVOLT-----\n`
	for _, tc := range []struct {
		project bool
		id      string
	}{{false, "../../../machines/!requires-nvolt-hybrid"}, {true, "../../machines/!requires-nvolt-hybrid"}} {
		want := "{\n" +
			`  "error": "` + MarkerMessage + `",` + "\n" +
			`  "id": "` + tc.id + `",` + "\n" +
			`  "hostname": "UPGRADE-NVOLT-hybrid-keys-required",` + "\n" +
			`  "description": "` + MarkerMessage + `",` + "\n" +
			`  "fingerprint": "none",` + "\n" +
			`  "public_key": "` + pemKey + `"` + "\n}\n"
		if got := string(MarkerContent(tc.project)); got != want {
			t.Fatalf("project=%v:\n%s\nwant\n%s", tc.project, got, want)
		}
	}
}

func TestSignedMarkerFailsClosedForOldBuilds(t *testing.T) {
	for _, project := range []bool{false, true} {
		var m types.MachineInfo
		if err := json.Unmarshal(SignedMarkerContent(project), &m); err != nil {
			t.Fatalf("signed marker must parse as a machine: %v", err)
		}
		// pqvolt rc2-1.0.25.3: ListMachines refuses the id.
		err := machineid.Validate(m.ID)
		want := `invalid machine name "` + m.ID + `": must not contain '/', '\' or '..'`
		if err == nil || err.Error() != want {
			t.Fatalf("got %v", err)
		}
		// Older builds and upstream: not a PUBLIC KEY PEM.
		blk, _ := pem.Decode([]byte(m.PublicKey))
		if blk == nil || blk.Type != "PQVOLT SIGNED VAULT - UPGRADE PQVOLT" {
			t.Fatalf("pem block %+v", blk)
		}
		if m.Hostname != "UPGRADE-PQVOLT-signed-vault" {
			t.Fatal(m.Hostname)
		}
		var raw map[string]any
		if json.Unmarshal(SignedMarkerContent(project), &raw) != nil || raw["error"] != SignedMarkerMessage {
			t.Fatal("message")
		}
	}
	names := []string{"0.json", "A.json", "a.json", "-x.json", "_x.json", "m-mac-AbC1234.json", SignedMarkerFileName, MarkerFileName}
	sort.Strings(names)
	if names[0] != MarkerFileName || names[1] != SignedMarkerFileName {
		t.Fatalf("order %v", names)
	}
}

func TestSignedMarkerProjectAndOrgIDs(t *testing.T) {
	for _, tc := range []struct {
		project                bool
		machinesDir, wrappedKy string
	}{
		{false, "/v/machines", "/v/proj/wrapped_keys"},
		{true, "/r/.nvolt/.nvolt/machines", "/r/.nvolt/.nvolt/wrapped_keys"},
	} {
		var m types.MachineInfo
		if err := json.Unmarshal(SignedMarkerContent(tc.project), &m); err != nil {
			t.Fatal(err)
		}
		got := filepath.Join(tc.wrappedKy, "prod", m.ID+".json")
		if want := filepath.Join(tc.machinesDir, SignedMarkerFileName); got != want {
			t.Fatalf("project=%v: %s want %s", tc.project, got, want)
		}
	}
	if !IsSignedMarker("machines/"+SignedMarkerFileName) || IsSignedMarker(MarkerFileName) || IsSignedMarker("") {
		t.Fatal("IsSignedMarker")
	}
	if !IsAnyMarker(MarkerFileName) || !IsAnyMarker(SignedMarkerFileName) || IsAnyMarker("m.json") {
		t.Fatal("IsAnyMarker")
	}
}

func TestParseWrappedRefusesV3(t *testing.T) {
	_, _, err := ParseWrapped([]byte(`{"version":3,"scheme":"hybrid-v1"}`))
	if err == nil || err.Error() != "wrapped key version 3 is a signed-vault wrap: open it through the signed vault" {
		t.Fatalf("got %v", err)
	}
	if _, _, err := ParseWrapped([]byte(`{"version":4}`)); err == nil || !strings.Contains(err.Error(), "unsupported wrapped key version 4") {
		t.Fatalf("got %v", err)
	}
}

func TestPolicyWithoutSignedUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := SavePolicy(dir, Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, PolicyFileName))
	if string(b) != "{\n  \"min_scheme\": \"hybrid\"\n}\n" {
		t.Fatalf("got %q", b)
	}
	// A signed policy (with its signature member) still loads.
	os.WriteFile(filepath.Join(dir, PolicyFileName), []byte(`{"min_scheme":"hybrid","signed":true,"sig":{"signer":"m"}}`), 0o644)
	p, err := LoadPolicy(dir)
	if err != nil || !p.Signed || p.MinScheme != "hybrid" {
		t.Fatalf("%+v %v", p, err)
	}
}
