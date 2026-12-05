package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 item 26: planForget, the pure planner of `machine forget`.

const planRoot = "/h/.nvolt"

func planPub(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nvcrypto.EncodePublicKeyPEM(&k.PublicKey)
	return string(pub)
}

func planState(id string, cur *types.MachineInfo) forgetState {
	st := forgetState{ID: id, Root: planRoot, Current: cur, PrivateKey: planRoot + "/private_key.pem",
		MachineInfoPath: planRoot + "/machines/machine-info.json", Sealed: map[string]string{},
		RecordPath: planRoot + "/retired/" + id + ".json"}
	if cur != nil && cur.ID == id {
		st.PublicKey = cur.PublicKey
	}
	return st
}

func items(p forgetPlan, k forgetKind, a forgetAction) []forgetItem {
	var out []forgetItem
	for _, it := range p.Items {
		if it.Kind == k && it.Action == a {
			out = append(out, it)
		}
	}
	return out
}

func deletedPaths(p forgetPlan) []string {
	var out []string
	for _, it := range p.Items {
		if it.Action != forgetKeep && it.Path != "" {
			out = append(out, it.Path)
		}
	}
	return out
}

const tpmURI = "pkcs11:token=wolfPKCS11;id=%01;type=private"

func TestPlanForgetSoftwareMachine(t *testing.T) {
	mi := &types.MachineInfo{ID: "m-sw", PublicKey: planPub(t), KeySource: &types.KeySource{Source: "software", PQSealer: "software"}}
	st := planState("m-sw", mi)
	st.PrivateKeyState = pkMatch
	st.Sealed[""] = "software"
	p := planForget(st)
	want := []string{filepath.Join(planRoot, "pq", "m-sw.sealed"), planRoot + "/private_key.pem", planRoot + "/machines/machine-info.json"}
	if got := deletedPaths(p); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("deleted %v, want %v\n%s", got, want, p.describe())
	}
	if !p.Current || p.empty() {
		t.Fatalf("plan %+v", p)
	}
}

func TestPlanForgetTPMMachine(t *testing.T) {
	src := &types.KeySource{Source: "pkcs11", Module: "embedded", URI: tpmURI, PinMode: "prompt", PQSealer: "tpm"}
	mi := &types.MachineInfo{ID: "m-tpm", PublicKey: planPub(t), KeySource: src}
	st := planState("m-tpm", mi)
	st.Sealed[""] = "tpm"
	st.Sealed[".prev"] = "tpm"
	st.Backups = []string{planRoot + "/pkcs11.backup-pre-tpmseal-20261201"}
	p := planForget(st)
	keys := items(p, kindTokenKey, forgetDelete)
	if len(keys) != 1 || !bytes.Equal(keys[0].Token.KeyID, []byte{1}) || !bytes.Equal(keys[0].Token.KeySPKI, spkiOf(mi.PublicKey)) {
		t.Fatalf("token key item %+v\n%s", keys, p.describe())
	}
	seals := items(p, kindSealKey, forgetDelete)
	cur, old := keyprovider.SealKeyLabels("m-tpm")
	if len(seals) != 1 || strings.Join(seals[0].Token.SealLabels, ",") != cur+","+old || seals[0].Token.KeyID != nil {
		t.Fatalf("seal key item %+v", seals)
	}
	if len(items(p, kindSealedSeed, forgetDelete)) != 2 || len(items(p, kindMachineInfo, forgetDelete)) != 1 {
		t.Fatalf("sealed/machine-info:\n%s", p.describe())
	}
	if b := items(p, kindTokenBackup, forgetKeep); len(b) != 1 {
		t.Fatalf("backup must be listed, not deleted:\n%s", p.describe())
	}
}

// A YubiKey/OpenSC machine: nothing on the card is destroyed; the FIDO2
// credential stays; local files go.
func TestPlanForgetPIVMachineUntouched(t *testing.T) {
	for _, src := range []*types.KeySource{
		{Source: "pkcs11", Module: "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03", PQSealer: "fido2"},
		{Source: "pkcs11", Module: "/usr/local/lib/libykcs11.dylib", URI: "pkcs11:token=YubiKey%20PIV%20%2312;id=%03", PQSealer: "fido2"},
		{Source: "pkcs11", Module: "/usr/lib/p11-kit-proxy.so", URI: "pkcs11:token=YubiKey%20PIV;id=%03", PQSealer: "fido2"},
	} {
		mi := &types.MachineInfo{ID: "m-yk", PublicKey: planPub(t), KeySource: src}
		st := planState("m-yk", mi)
		st.Sealed[""] = "fido2"
		p := planForget(st)
		for _, it := range p.Items {
			if it.Token != nil && it.Action == forgetDelete {
				t.Fatalf("%s: a token item is destroyed on a PIV card: %+v", src.Module, it)
			}
		}
		if len(items(p, kindPIV, forgetUnref)) != 1 || len(items(p, kindFIDO2, forgetKeep)) != 1 {
			t.Fatalf("%s: PIV unref / FIDO2 keep missing:\n%s", src.Module, p.describe())
		}
		if !strings.Contains(p.describe(), "slot is untouched") {
			t.Fatalf("message must say the slot is untouched:\n%s", p.describe())
		}
		if len(items(p, kindSealedSeed, forgetDelete)) != 1 {
			t.Fatalf("sealed file must go:\n%s", p.describe())
		}
	}
}

// --privkey key file: only the guard (pqvolt's reference) goes; the file is
// listed as never touched and no item deletes it.
func TestPlanForgetKeyFileNeverTouched(t *testing.T) {
	kf := "/home/u/.ssh/id_ed25519"
	mi := &types.MachineInfo{ID: "m-kf", PublicKey: planPub(t), KeySource: &types.KeySource{Source: "software", Path: kf, PQSealer: "software"}}
	st := planState("m-kf", mi)
	st.PrivateKeyState = pkGuard
	st.Sealed[""] = "software"
	p := planForget(st)
	for _, path := range deletedPaths(p) {
		if path == kf {
			t.Fatalf("the key file is deleted:\n%s", p.describe())
		}
	}
	if k := items(p, kindKeyFile, forgetKeep); len(k) != 1 || k[0].What != kf {
		t.Fatalf("key file not listed as kept:\n%s", p.describe())
	}
	if g := items(p, kindKeyFileRef, forgetUnref); len(g) != 1 || g[0].Path != st.PrivateKey {
		t.Fatalf("guard:\n%s", p.describe())
	}
	// --retired never touches the guard or the key file either.
	st.Retired = true
	if r := planForget(st); !r.empty() {
		t.Fatalf("--retired on a key-file machine:\n%s", r.describe())
	}
}

// Another machine id: only its own files; this computer's private key and
// identity are not in the plan.
func TestPlanForgetOtherMachine(t *testing.T) {
	self := &types.MachineInfo{ID: "m-self", PublicKey: planPub(t), KeySource: &types.KeySource{Source: "software"}}
	st := planState("m-old", self)
	st.PrivateKeyState = pkOther
	if p := planForget(st); !p.empty() || len(p.Items) != 0 {
		t.Fatalf("nothing local: %+v", p.Items)
	}
	st.Sealed[""] = "keychain"
	st.SEBlob = planRoot + "/se/m-old.key"
	st.Keychain = true
	p := planForget(st)
	if p.Current || len(items(p, kindMachineInfo, forgetDelete)) != 0 || len(items(p, kindPrivateKey, forgetDelete)) != 0 {
		t.Fatalf("touches this computer's identity:\n%s", p.describe())
	}
	if len(items(p, kindKeychain, forgetDelete)) != 1 || len(items(p, kindSEKey, forgetDelete)) != 1 || len(items(p, kindSealedSeed, forgetDelete)) != 1 {
		t.Fatalf("plan:\n%s", p.describe())
	}
}

// A token source whose machine public key is unknown is not destroyed.
func TestPlanForgetUnknownPublicKey(t *testing.T) {
	self := &types.MachineInfo{ID: "m-self", PublicKey: planPub(t)}
	st := planState("m-old", self)
	st.Record = &retiredRecord{MachineID: "m-old", Sources: []retiredSource{{KeySource: types.KeySource{Source: "pkcs11", Module: "embedded", URI: tpmURI}}}}
	p := planForget(st)
	if len(items(p, kindTokenKey, forgetDelete)) != 0 || len(items(p, kindTokenKey, forgetKeep)) != 1 {
		t.Fatalf("plan:\n%s", p.describe())
	}
	if len(items(p, kindRetired, forgetDelete)) != 1 { // the seal key item makes it non-empty
		t.Fatalf("record:\n%s", p.describe())
	}
}

// --retired after `rebind --software` (key back in private_key.pem): the
// old TPM key pair and its unused seal keys go; the pem (now the key) stays.
func TestPlanRetiredAfterRebindToSoftware(t *testing.T) {
	pub := planPub(t)
	mi := &types.MachineInfo{ID: "m-r", PublicKey: pub, KeySource: &types.KeySource{Source: "software", PQSealer: "software"}}
	st := planState("m-r", mi)
	st.Retired = true
	st.PrivateKeyState = pkMatch
	st.Sealed[""] = "software"
	st.Record = &retiredRecord{MachineID: "m-r", PublicKey: pub, Sources: []retiredSource{{KeySource: types.KeySource{Source: "pkcs11", Module: "embedded", URI: tpmURI, PinMode: "env"}}}}
	p := planForget(st)
	keys := items(p, kindTokenKey, forgetDelete)
	cur, old := keyprovider.SealKeyLabels("m-r")
	if len(keys) != 1 || strings.Join(keys[0].Token.SealLabels, ",") != cur+","+old {
		t.Fatalf("token item:\n%s", p.describe())
	}
	for _, path := range deletedPaths(p) {
		if path == st.PrivateKey || strings.HasSuffix(path, "m-r.sealed") || path == st.MachineInfoPath {
			t.Fatalf("--retired deletes the current key or seed: %s\n%s", path, p.describe())
		}
	}
	if len(items(p, kindRetired, forgetDelete)) != 1 {
		t.Fatalf("record not removed:\n%s", p.describe())
	}
}

// --retired after `rebind --pkcs11` and a pq rotation on the TPM: the
// software copy, the replaced seed and the .old seal key go; the current
// token key, seal key and seed never.
func TestPlanRetiredAfterRebindToTPMAndRotation(t *testing.T) {
	pub := planPub(t)
	src := &types.KeySource{Source: "pkcs11", Module: "embedded", URI: tpmURI, PinMode: "prompt", PQSealer: "tpm"}
	mi := &types.MachineInfo{ID: "m-t", PublicKey: pub, KeySource: src}
	st := planState("m-t", mi)
	st.Retired = true
	st.PrivateKeyState = pkMatch
	st.Sealed[""] = "tpm"
	st.Sealed[".prev"] = "tpm"
	st.Sealed[".new"] = "tpm"
	// A record of the same token object (other module path) and of another token.
	st.Record = &retiredRecord{MachineID: "m-t", PublicKey: pub, Sources: []retiredSource{
		{KeySource: types.KeySource{Source: "pkcs11", Module: `C:\pqvolt\wolfpkcs11.dll`, URI: tpmURI}},
		{KeySource: types.KeySource{Source: "pkcs11", Module: "/usr/lib/softhsm/libsofthsm2.so", URI: "pkcs11:token=old;id=%05"}},
	}}
	p := planForget(st)
	cur, old := keyprovider.SealKeyLabels("m-t")
	for _, it := range p.Items {
		if it.Token == nil || it.Action != forgetDelete {
			continue
		}
		for _, l := range it.Token.SealLabels {
			if l == cur {
				t.Fatalf("the current seal key is in the plan:\n%s", p.describe())
			}
		}
		if bytes.Equal(it.Token.KeyID, []byte{1}) {
			t.Fatalf("the current token key is in the plan:\n%s", p.describe())
		}
	}
	if k := items(p, kindTokenKey, forgetKeep); len(k) != 1 || !strings.Contains(k[0].Why, "current backing") {
		t.Fatalf("same object not kept:\n%s", p.describe())
	}
	if k := items(p, kindTokenKey, forgetDelete); len(k) != 1 || !bytes.Equal(k[0].Token.KeyID, []byte{5}) || k[0].Token.SealLabels != nil {
		t.Fatalf("other token item:\n%s", p.describe())
	}
	if s := items(p, kindSealKey, forgetDelete); len(s) != 1 || strings.Join(s[0].Token.SealLabels, ",") != old || !s[0].PQOld {
		t.Fatalf(".old seal key:\n%s", p.describe())
	}
	sealed := items(p, kindSealedSeed, forgetDelete)
	if len(sealed) != 2 || !sealed[0].PQOld || strings.HasSuffix(sealed[0].Path, ".sealed") {
		t.Fatalf("sealed:\n%s", p.describe())
	}
	if len(items(p, kindPrivateKey, forgetDelete)) != 1 || !p.hasPQOld() {
		t.Fatalf("pem / pq-old:\n%s", p.describe())
	}
}

// The software sealer keyed from private_key.pem keeps it under --retired.
func TestPlanRetiredKeepsPEMForSoftwareSealer(t *testing.T) {
	mi := &types.MachineInfo{ID: "m-s", PublicKey: planPub(t), KeySource: &types.KeySource{Source: "pkcs11", Module: "embedded", URI: tpmURI, PQSealer: "software"}}
	st := planState("m-s", mi)
	st.Retired = true
	st.PrivateKeyState = pkMatch
	if p := planForget(st); !p.empty() {
		t.Fatalf("pem keys the software sealer:\n%s", p.describe())
	}
	if !pemNeeded(&types.KeySource{Source: "software"}) || !pemNeeded(nil) || pemNeeded(&types.KeySource{Source: "software", Path: "/k", PQSealer: "software"}) {
		t.Fatal("pemNeeded")
	}
}

func TestPlanRetiredPIVRecordUnref(t *testing.T) {
	pub := planPub(t)
	mi := &types.MachineInfo{ID: "m-p", PublicKey: pub, KeySource: &types.KeySource{Source: "software"}}
	st := planState("m-p", mi)
	st.Retired = true
	st.PrivateKeyState = pkMatch
	st.Record = &retiredRecord{MachineID: "m-p", PublicKey: pub, Sources: []retiredSource{
		{KeySource: types.KeySource{Source: "pkcs11", Module: "/Library/OpenSC/lib/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03"}},
	}}
	p := planForget(st)
	if len(items(p, kindPIV, forgetUnref)) != 1 || len(items(p, kindTokenKey, forgetDelete)) != 0 || len(items(p, kindRetired, forgetDelete)) != 1 {
		t.Fatalf("plan:\n%s", p.describe())
	}
}

// --retired for a machine that is not this computer's identity plans nothing.
func TestPlanRetiredOtherID(t *testing.T) {
	st := planState("m-x", &types.MachineInfo{ID: "m-self"})
	st.Retired = true
	st.Sealed[".prev"] = "tpm"
	if p := planForget(st); !p.empty() {
		t.Fatalf("plan:\n%s", p.describe())
	}
}
