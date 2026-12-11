package members

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

func (tm *testMachine) member() Member {
	p := PublicOf(tm.key.Public())
	return Member{MachineID: tm.m.ID, Signing: &p, PublicKeyFP: tm.m.Fingerprint, PQFP: tm.m.PQ.Fingerprint}
}

func newRoot(t *testing.T) *sign.PrivateKey {
	t.Helper()
	seed, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGenesisVaultID(t *testing.T) {
	a := newMachine(t, "a", "p256")
	root := newRoot(t)
	data, id, err := BuildGenesis(Genesis{Layout: LayoutOrg, Members: []Member{a.member()}}, root)
	if err != nil {
		t.Fatal(err)
	}
	if id != sign.VaultID(root.Public()) {
		t.Fatal("vault id")
	}
	if _, err := signedfile.Verify(data, signedfile.RoleRoot, id, "members/genesis.json", root.Public()); err != nil {
		t.Fatal(err)
	}
	rec, err := ParseRecord(GenesisFile, data)
	if err != nil {
		t.Fatal(err)
	}
	g := rec.(*Genesis)
	if g.Format != Format || g.Layout != LayoutOrg || len(g.Members) != 1 || g.Members[0].MachineID != a.m.ID {
		t.Fatalf("%+v", g)
	}
	if _, _, err := BuildGenesis(Genesis{Layout: "weird", Members: []Member{a.member()}}, root); err == nil {
		t.Fatal("bad layout accepted")
	}
	if _, _, err := BuildGenesis(Genesis{Layout: LayoutOrg}, root); err == nil {
		t.Fatal("genesis without members accepted")
	}
}

func TestRecordNameMatchesHash(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	id := testVaultID(t)
	name, data, err := BuildRecord(&Vouch{Member: b.member()}, id, a.m.ID, a.key)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := signedfile.Hash(data)
	if want := "vouch-" + b.m.ID + "-" + h[7:23] + ".json"; name != want {
		t.Fatalf("name %s want %s", name, want)
	}
	rec, err := ParseRecord(name, data)
	if err != nil {
		t.Fatal(err)
	}
	if v := rec.(*Vouch); v.Member.MachineID != b.m.ID || v.Type != TypeVouch || v.V != 1 {
		t.Fatalf("%+v", v)
	}
	sigs, err := signedfile.RecordSigs(data)
	if err != nil || len(sigs) != 1 || sigs[0].Signer != a.m.ID {
		t.Fatal(sigs, err)
	}
	if err := signedfile.VerifyRecordSig(data, sigs[0], id, RecordPath(name), a.key.Public()); err != nil {
		t.Fatal(err)
	}
}

func TestParseRecordRejectsRenamed(t *testing.T) {
	a, b, c := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "p256")
	id := testVaultID(t)
	name, data, err := BuildRecord(&Vouch{Member: b.member()}, id, a.m.ID, a.key)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(name, b.m.ID, c.m.ID, 1),
		strings.Replace(name, "vouch-", "removal-", 1),
		name[:len(name)-6] + otherHexDigit(name[len(name)-6]) + ".json",
	} {
		_, err := ParseRecord(bad, data)
		if err == nil || !errors.Is(err, ErrUnverified) || err.Error() != "signed vault: members/"+bad+": record name does not match its content" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

func TestParseRecordRejectsUnknownField(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	id := testVaultID(t)
	for _, tc := range []struct {
		name string
		edit func(m map[string]any)
	}{
		{"extra", func(m map[string]any) { m["extra"] = 1 }},
		{"nested", func(m map[string]any) { m["member"].(map[string]any)["role"] = "admin" }},
		{"type", func(m map[string]any) { m["type"] = "promote" }},
		{"version", func(m map[string]any) { m["v"] = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vouch := &Vouch{Member: b.member()}
			if _, _, err := setHeader(vouch); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(vouch)
			var m map[string]any
			json.Unmarshal(raw, &m)
			tc.edit(m)
			raw, _ = json.Marshal(m)
			name, err := RecordName("vouch", b.m.ID, raw)
			if err != nil {
				t.Fatal(err)
			}
			data, err := signedfile.Sign(raw, signedfile.RoleRecord, id, RecordPath(name), a.m.ID, a.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseRecord(name, data); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestAddSecondSignatureKeepsHash(t *testing.T) {
	a, b, c := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "rsa")
	id := testVaultID(t)
	name, data, err := BuildRecord(&Removal{Member: c.member(), Access: []string{"app/prod"}}, id, a.m.ID, a.key)
	if err != nil {
		t.Fatal(err)
	}
	h1, _ := signedfile.Hash(data)
	fh1, _ := signedfile.FileHash(data)
	data2, err := AddSignature(data, name, id, b.m.ID, b.key)
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := signedfile.Hash(data2)
	fh2, _ := signedfile.FileHash(data2)
	if h1 != h2 || fh1 == fh2 {
		t.Fatal("hash must stay, file hash must change")
	}
	if _, err := ParseRecord(name, data2); err != nil {
		t.Fatal(err)
	}
	sigs, err := signedfile.RecordSigs(data2)
	if err != nil || len(sigs) != 2 {
		t.Fatal(sigs, err)
	}
	if _, err := AddSignature(data2, name, id, b.m.ID, b.key); err == nil {
		t.Fatal("second signature by the same signer accepted")
	}
}

// otherHexDigit is a hex digit other than c (the hash's last digit may be 0).
func otherHexDigit(c byte) string {
	if c == '0' {
		return "1"
	}
	return "0"
}
