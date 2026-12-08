package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/types"
)

// upstreamMachineInfo is upstream nvolt's MachineInfo (e568f75,
// pkg/types/types.go) verbatim: no key_type, no pq block.
type upstreamMachineInfo struct {
	ID          string             `json:"id"`
	PublicKey   string             `json:"public_key"`
	Fingerprint string             `json:"fingerprint"`
	Hostname    string             `json:"hostname"`
	Description string             `json:"description"`
	CreatedAt   time.Time          `json:"created_at"`
	KeySource   *upstreamKeySource `json:"key_source,omitempty"`
}

type upstreamKeySource struct {
	Source   string `json:"source,omitempty"`
	Module   string `json:"module,omitempty"`
	URI      string `json:"uri,omitempty"`
	PinMode  string `json:"pin_mode,omitempty"`
	OAEPMode string `json:"oaep_mode,omitempty"`
}

// upstreamListMachines is e568f75's ListMachines: every regular file in
// machines/ through LoadMachineInfoFromFile (json.Unmarshal), skipping
// files that do not parse.
func upstreamListMachines(dir string) []*upstreamMachineInfo {
	entries, _ := os.ReadDir(dir)
	var out []*upstreamMachineInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var m upstreamMachineInfo
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		out = append(out, &m)
	}
	return out
}

// A machine file carrying pq.sealed_seed (item 20G) still parses for
// upstream nvolt: the field is ignored and every upstream field is intact.
func TestSealedSeedFieldHarmlessToUpstream(t *testing.T) {
	paths, _ := tempLocalVault(t)
	rsa, _ := rsaInfo(t, "m-rsa")
	if err := AddMachineToVault(paths, rsa); err != nil {
		t.Fatal(err)
	}
	pq := &types.PQInfo{Alg: "ml-kem-768", PublicKey: "AAAA", Fingerprint: "SHA256:x", Sealer: "fido2",
		SealedSeed: &types.SealedSeed{V: 1, Sealer: "fido2", Blob: "TlZQUTI="}}
	if err := PublishMachinePQ(paths, rsa.ID, pq); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(paths.GetMachineInfoPath(rsa.ID))
	var probe map[string]map[string]any
	json.Unmarshal(raw, &probe)
	if probe["pq"]["sealed_seed"] == nil {
		t.Fatalf("sealed_seed not written:\n%s", raw)
	}
	var got *upstreamMachineInfo
	for _, m := range upstreamListMachines(paths.Machines) {
		if m.ID == rsa.ID {
			got = m
		}
	}
	if got == nil || got.PublicKey != rsa.PublicKey || got.Fingerprint != rsa.Fingerprint || got.Hostname != rsa.Hostname {
		t.Fatalf("upstream parse: %+v", got)
	}
	// and this build reads it back
	ms, err := ListMachines(paths)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.ID == rsa.ID && (m.PQ == nil || m.PQ.SealedSeed == nil || *m.PQ.SealedSeed != *pq.SealedSeed) {
			t.Fatalf("round trip: %+v", m.PQ)
		}
	}
}
