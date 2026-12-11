package vaultops

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

func TestSignedUnwrapBothMachines(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			s := f.open()
			for _, m := range []*sMach{f.a, f.b} {
				mk, err := s.Unwrap("prod", m.m.ID, m.ck, m.pq)
				if err != nil || !bytes.Equal(mk, f.mk) {
					t.Fatalf("%s: %v", m.m.ID, err)
				}
				if err := s.VerifyFile(s.wrapPath("prod", m.m.ID)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSignedGrantWritesVouch(t *testing.T) {
	f := newSignedFixture(t, "org")
	c := signedMachine(t, "mach-c", "p256")
	f.write("machines/"+c.m.ID+".json", c.machineFile(t, f.id))
	s := f.open()
	if s.State.StatusOf(c.m.ID) != members.StatusUnknown {
		t.Fatal("c already a member")
	}
	// Review 25.4 A2: vouching needs the confirmed v2 machine code.
	if _, _, err := s.Grant("prod", c.m.ID, f.mk, f.a.signer()); !errors.Is(err, ErrApproval) {
		t.Fatalf("vouch without a confirmed code: %v", err)
	}
	v1, _ := MachineCode(c.m)
	if _, _, err := s.Grant("prod", c.m.ID, f.mk, f.a.signer(), v1); !errors.Is(err, ErrApproval) {
		t.Fatalf("vouch with the v1 code: %v", err)
	}
	ws, vouched, err := s.Grant("prod", c.m.ID, f.mk, f.a.signer(), approvedCode(t, c.m))
	if err != nil || !vouched || len(ws) != 2 || !strings.Contains(ws[0].Path, "vouch-"+c.m.ID+"-") {
		t.Fatal(ws, vouched, err)
	}
	apply(t, ws...)
	s = f.open()
	if s.State.StatusOf(c.m.ID) != members.StatusMember {
		t.Fatal("c not a member")
	}
	if mk, err := s.Unwrap("prod", c.m.ID, c.ck, c.pq); err != nil || !bytes.Equal(mk, f.mk) {
		t.Fatal(err)
	}
	// Granting again writes nothing.
	if ws, vouched, err := s.Grant("prod", c.m.ID, f.mk, f.a.signer()); err != nil || vouched || len(ws) != 0 {
		t.Fatal(ws, vouched, err)
	}
	// The new member's own writes count.
	if _, err := s.PutSecret("prod", "C", "v", f.mk, c.signer()); err != nil {
		t.Fatal(err)
	}
}

func TestGrantRefusesSwappedKey(t *testing.T) {
	f := newSignedFixture(t, "org")
	evil := p256Machine(t, "evil", true)
	lp := "machines/" + f.b.m.ID + ".json"
	f.editJSON(lp, func(m map[string]any) { m["public_key"] = evil.m.PublicKey })
	before := snapshot(t, f.root())
	s := f.open()
	if _, err := s.CheckTarget(f.b.m.ID); err == nil || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	ws, _, err := s.Grant("prod", f.b.m.ID, f.mk, f.a.signer())
	if err == nil || len(ws) != 0 {
		t.Fatal("granted")
	}
	if _, err := s.RewrapExisting("prod", f.mk, f.a.signer()); err == nil {
		t.Fatal("rewrapped for a swapped key")
	}
	// B re-signed its file with the attacker's key material: not the member key.
	evilSigned := signedMachine(t, f.b.m.ID, "p256")
	f.write(lp, evilSigned.machineFile(t, f.id))
	if _, err := f.open().CheckTarget(f.b.m.ID); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("got %v", err)
	}
	after := snapshot(t, f.root())
	delete(after, f.abs(lp))
	delete(before, f.abs(lp))
	if len(after) != len(before) {
		t.Fatal("files written")
	}
}

func TestGrantRefusesUnsignedMachine(t *testing.T) {
	f := newSignedFixture(t, "project")
	c := p256Machine(t, "mach-c", true)
	saveMachine(t, f.v, c.m)
	_, _, err := f.open().Grant("prod", c.m.ID, f.mk, f.a.signer())
	if err == nil || err.Error() != "signed vault: machines/mach-c.json: not signed" {
		t.Fatalf("got %v", err)
	}
}

func TestGrantRefusesRemovedMachine(t *testing.T) {
	f := newSignedFixture(t, "org")
	rn := f.addRecord(&members.Removal{Member: f.b.member()}, f.a)
	_, _, err := f.open().Grant("prod", f.b.m.ID, f.mk, f.a.signer())
	want := "signed vault: machine " + f.b.m.ID + " was removed (removal " + members.H12(f.recordHash(rn)) + "): re-admit it to grant it again"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// A removed machine cannot grant either.
	c := signedMachine(t, "mach-c", "p256")
	f.write("machines/"+c.m.ID+".json", c.machineFile(t, f.id))
	if _, _, err := f.open().Grant("prod", c.m.ID, f.mk, f.b.signer()); err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("got %v", err)
	}
}

func TestSignedUnwrapChecksKeyID(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	lp := f.lp("wrapped_keys/prod/" + f.b.m.ID + ".json")
	// A member with access wraps another key under the current key_id.
	other := masterKey(t)
	der, _ := members.ClassicalDER(f.b.m)
	ek, _ := members.PQPublic(f.b.m)
	sealed, err := hybrid.Wrap(hybrid.Recipient{KeyType: "rsa", ClassicalPub: der, PQPub: ek},
		hybrid.Context{MachineID: f.b.m.ID, Project: "app", Environment: "prod"}, other)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := sign.MasterKeyID(f.mk)
	b64 := base64.StdEncoding.EncodeToString
	raw, _ := json.Marshal(&model.WrappedKeyV2{Version: 3, Scheme: model.SchemeV2, MachineID: f.b.m.ID,
		Classical: model.AlgCT{Alg: sealed.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(sealed.ClassicalCT)},
		PQ:        model.AlgCT{Alg: sealed.PQAlg, PublicKeyFingerprint: hybrid.Fingerprint(ek), CT: b64(sealed.PQCT)},
		Nonce:     b64(sealed.Nonce), WrappedKey: b64(sealed.Ciphertext), GrantedBy: f.a.m.ID, GrantedAt: time.Now(), KeyID: id})
	envKey, _ := sign.EnvKeyFromMaster(f.mk)
	data, err := s.signFile(raw, lp, f.a.signer(), envKey)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, data)
	_, err = f.open().Unwrap("prod", f.b.m.ID, f.b.ck, f.b.pq)
	if err == nil || err.Error() != "signed vault: "+lp+": wrap does not hold the key it names" {
		t.Fatalf("got %v", err)
	}
	// After a rotation of keyinfo, A's wrap holds the older key.
	rotateKeyInfo(t, f, f.open(), masterKey(t))
	_, err = f.open().Unwrap("prod", f.a.m.ID, f.a.ck, f.a.pq)
	alp := f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json")
	if !errors.Is(err, ErrStaleKey) || err.Error() != "signed vault: "+alp+": wrap holds an older key" {
		t.Fatalf("got %v", err)
	}
}

func TestCreateEnvTwiceRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	k := masterKey(t)
	ws, err := s.CreateEnv("staging", k, f.a.signer(), []string{f.b.m.ID})
	if err != nil || len(ws) != 3 {
		t.Fatal(ws, err)
	}
	apply(t, ws...)
	s = f.open()
	if mk, err := s.Unwrap("staging", f.b.m.ID, f.b.ck, f.b.pq); err != nil || !bytes.Equal(mk, k) {
		t.Fatal(err)
	}
	want := "signed vault: environment app/staging already exists on this machine with another key; refusing a re-created environment"
	if _, err := s.CreateEnv("staging", masterKey(t), f.a.signer(), nil); !errors.Is(err, ErrEnvFork) || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// Even after the keyinfo file is deleted, this machine remembers.
	os.Remove(s.keyInfoPath("staging"))
	if _, err := f.open().CreateEnv("staging", masterKey(t), f.a.signer(), nil); !errors.Is(err, ErrEnvFork) {
		t.Fatalf("got %v", err)
	}
}

func TestWrapV3FailsInOldParser(t *testing.T) {
	f := newSignedFixture(t, "project")
	data := f.read("wrapped_keys/prod/" + f.a.m.ID + ".json")
	if _, _, err := model.ParseWrapped(data); err == nil || err.Error() != "wrapped key version 3 is a signed-vault wrap: open it through the signed vault" {
		t.Fatalf("got %v", err)
	}
	// The unsigned Unwrap refuses it too.
	if _, err := f.v.Unwrap("prod", f.a.m.ID, f.a.ck, f.a.pq); err == nil {
		t.Fatal("unsigned unwrap opened a v3 wrap")
	}
}

// machine upgrade in a signed vault: new pq key (pq.replaces), same signing
// key re-wrapped; grants and rewraps keep working without a new vouch.
func TestRewrapAfterMachineUpgrade(t *testing.T) {
	f := newSignedFixture(t, "org")
	old := f.b.m.PQ.Fingerprint
	addPQ(t, f.b.fixture)
	f.b.m.PQ.Replaces = []string{old}
	si, err := members.RewrapSigningSeed(f.b.m, f.b.key, f.b.seed)
	if err != nil {
		t.Fatal(err)
	}
	f.b.m.Signing = si
	f.write("machines/"+f.b.m.ID+".json", f.b.machineFile(t, f.id))
	s := f.open()
	if _, err := s.CheckTarget(f.b.m.ID); err != nil {
		t.Fatal(err)
	}
	ws, err := s.RewrapExisting("prod", f.mk, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, ws...)
	if mk, err := f.open().Unwrap("prod", f.b.m.ID, f.b.ck, f.b.pq); err != nil || !bytes.Equal(mk, f.mk) {
		t.Fatal(err)
	}
	// A pq key that does not replace the vouched one is refused.
	addPQ(t, f.b.fixture)
	si, _ = members.RewrapSigningSeed(f.b.m, f.b.key, f.b.seed)
	f.b.m.Signing = si
	f.write("machines/"+f.b.m.ID+".json", f.b.machineFile(t, f.id))
	if _, err := f.open().CheckTarget(f.b.m.ID); err == nil {
		t.Fatal("unrelated pq key accepted")
	}
}
