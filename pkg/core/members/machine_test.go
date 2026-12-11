package members

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestSigningInfoRoundTrip(t *testing.T) {
	for _, kt := range []string{"p256", "rsa"} {
		t.Run(kt, func(t *testing.T) {
			tm := newMachine(t, "a", kt)
			k, err := OpenSigningSeed(tm.m, tm.ck, tm.pq)
			if err != nil {
				t.Fatal(err)
			}
			if !k.Public().Equal(tm.key.Public()) {
				t.Fatal("opened key differs")
			}
			if tm.m.Signing.Fingerprint != tm.key.Public().Fingerprint() {
				t.Fatal("fingerprint")
			}
			// Another machine's keys cannot open it.
			other := newMachine(t, "b", "p256")
			if _, err := OpenSigningSeed(tm.m, other.ck, other.pq); err == nil {
				t.Fatal("opened with other keys")
			}
			// A published key that does not match the seed is refused.
			tm.m.Signing.Public = other.m.Signing.Public
			if _, err := OpenSigningSeed(tm.m, tm.ck, tm.pq); err == nil || err.Error() != "members: signing seed does not match the published signing key" {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestSigningInfoNeedsPQ(t *testing.T) {
	tm := newMachine(t, "a", "p256")
	tm.m.PQ = nil
	if _, err := NewSigningInfo(tm.m, tm.seed); err == nil || !strings.Contains(err.Error(), "no pq key") {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyMachineFileSelfSigned(t *testing.T) {
	id := testVaultID(t)
	tm := newMachine(t, "a", "p256")
	m, pub, err := VerifyMachineFile(tm.file(t, id), tm.m.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != tm.m.ID || !pub.Equal(tm.key.Public()) {
		t.Fatal("wrong result")
	}
	// Another vault ID or another file name fails.
	other := newMachine(t, "x", "p256")
	if _, _, err := VerifyMachineFile(tm.file(t, id), tm.m.ID, sign0VaultID(t, other)); err == nil {
		t.Fatal("verified under another vault ID")
	}
	if _, _, err := VerifyMachineFile(tm.file(t, id), other.m.ID, id); err == nil {
		t.Fatal("verified under another id")
	}
}

func sign0VaultID(t *testing.T, tm *testMachine) string {
	t.Helper()
	return vaultIDOf(tm.key.Public())
}

func TestVerifyMachineFileRejectsOtherSigner(t *testing.T) {
	id := testVaultID(t)
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "rsa")
	raw, _ := MarshalMachine(a.m)
	// b signs a's file under a's name: b may not sign it.
	data, err := signAs(raw, a.m.ID, b, id)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = VerifyMachineFile(data, a.m.ID, id)
	if err == nil || err.Error() != "signed vault: machines/"+a.m.ID+".json: "+b.m.ID+" may not sign this file" || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	// b's key in a's name (signer a) does not verify.
	data, err = SignMachineFile(raw, a.m.ID, b.key, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = VerifyMachineFile(data, a.m.ID, id); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyMachineFileRejectsSwappedPublicKey(t *testing.T) {
	id := testVaultID(t)
	a, evil := newMachine(t, "a", "p256"), newMachine(t, "evil", "p256")
	var m map[string]any
	if err := json.Unmarshal(a.file(t, id), &m); err != nil {
		t.Fatal(err)
	}
	m["public_key"] = evil.m.PublicKey
	data, _ := json.Marshal(m)
	if _, _, err := VerifyMachineFile(data, a.m.ID, id); err == nil || err.Error() != "signed vault: machines/"+a.m.ID+".json: signature does not verify (ed25519)" {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyMachineFileRejectsStaleSeedWrap(t *testing.T) {
	id := testVaultID(t)
	a := newMachine(t, "a", "p256")
	old := a.m.Signing
	a.pq = newPQ(t, a.m) // new pq key, seed still wrapped to the old one
	a.m.Signing = old
	_, _, err := VerifyMachineFile(a.file(t, id), a.m.ID, id)
	if err == nil || err.Error() != "members: machines/"+a.m.ID+".json: wrapped signing seed is for other keys" {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyMachineFileUnsigned(t *testing.T) {
	id := testVaultID(t)
	a := newMachine(t, "a", "p256")
	raw, _ := MarshalMachine(a.m)
	if _, _, err := VerifyMachineFile(raw, a.m.ID, id); err == nil || err.Error() != "signed vault: machines/"+a.m.ID+".json: not signed" {
		t.Fatalf("got %v", err)
	}
}

// Upstream compatibility: a machine without a signing block marshals exactly
// as before the signing field existed.
func TestMachineInfoJSONUnchangedWithoutSigning(t *testing.T) {
	m := types.MachineInfo{ID: "m-host-AbC1234", PublicKey: "PEM", Fingerprint: "SHA256:AbC1234", Hostname: "host",
		Description: "Machine: host", CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	got, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "id": "m-host-AbC1234",
  "public_key": "PEM",
  "fingerprint": "SHA256:AbC1234",
  "hostname": "host",
  "description": "Machine: host",
  "created_at": "2026-01-02T03:04:05Z"
}`
	if string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	m.PQ = &types.PQInfo{Alg: "ml-kem-768", PublicKey: "x", Fingerprint: "y", Sealer: "software"}
	got, _ = json.Marshal(m)
	if strings.Contains(string(got), "signing") {
		t.Fatalf("signing field without a signing block: %s", got)
	}
}

func TestUpgradeKeepsSigningKey(t *testing.T) {
	id := testVaultID(t)
	a := newMachine(t, "a", "p256")
	oldPQ := a.m.PQ.Fingerprint
	// machine upgrade: new pq key, same signing key, seed wrapped to the new keys.
	a.pq = newPQ(t, a.m)
	a.m.PQ.Replaces = []string{oldPQ}
	si, err := RewrapSigningSeed(a.m, a.key, a.seed)
	if err != nil {
		t.Fatal(err)
	}
	a.m.Signing = si
	m, pub, err := VerifyMachineFile(a.file(t, id), a.m.ID, id)
	if err != nil || !pub.Equal(a.key.Public()) || m.PQ.Fingerprint == oldPQ {
		t.Fatal(err)
	}
	k, err := OpenSigningSeed(a.m, a.ck, a.pq)
	if err != nil || !k.Public().Equal(a.key.Public()) {
		t.Fatal(err)
	}
	other := newMachine(t, "b", "p256")
	if _, err := RewrapSigningSeed(a.m, a.key, other.seed); err == nil {
		t.Fatal("other seed accepted")
	}
}
