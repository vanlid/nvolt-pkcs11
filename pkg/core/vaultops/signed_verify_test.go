package vaultops

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// staleFix: prod rotated k1 → k2 while a branch added LATE under k1 (merged
// afterwards). oldWrap is A's k1 wrap from before the rotation (history).
type staleFix struct {
	*signedFix
	k2      []byte
	oldWrap []byte
}

func newStaleFix(t *testing.T, layout string) *staleFix {
	t.Helper()
	f := newSignedFixture(t, layout)
	late, err := f.open().PutSecret("prod", "LATE", "late-value", f.mk, f.b.signer())
	if err != nil {
		t.Fatal(err)
	}
	oldWrap := f.read(f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json"))
	k2 := masterKey(t)
	p, err := f.open().PrepareRotate("prod", f.mk, k2, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	apply(t, late) // the merge
	return &staleFix{signedFix: f, k2: k2, oldWrap: oldWrap}
}

func TestVerifyAllReportsEverything(t *testing.T) {
	f := newStaleFix(t, "org")
	// One bad signature, one unsigned file, one ignored record (+ the stale secret).
	f.editJSON(f.lp("secrets/prod/API_KEY.enc.json"), func(m map[string]any) { m["nonce"] = "AAAAAAAAAAAAAAAA" })
	up, _ := json.Marshal(types.EncryptedSecret{Version: 2, Data: "AAAA", Nonce: "AAAA"})
	f.write(f.lp("secrets/prod/UP.enc.json"), up)
	c := signedMachine(t, "mach-c", "p256")
	rec := f.addRecord(&members.Vouch{Member: c.member()}, c)
	s := f.open()
	if p, err := s.VerifyAll(); err != nil || len(p) != 4 {
		t.Fatalf("%d problems: %+v %v", len(p), p, err)
	}
	probs, _ := s.VerifyAll()
	id1, _ := sign.MasterKeyID(f.mk)
	id2, _ := sign.MasterKeyID(f.k2)
	want := []Problem{
		{"app/secrets/prod/API_KEY.enc.json", "signed vault: app/secrets/prod/API_KEY.enc.json: signature does not verify (ed25519)", ProblemUnverified},
		{"app/secrets/prod/LATE.enc.json", "signed vault: secret LATE in app/prod is encrypted with an older key (" + id1[:8] + ", current " + id2[:8] + "): run 'pqvolt vault verify --fix' on a machine that held the old key", ProblemStaleKey},
		{"app/secrets/prod/UP.enc.json", "signed vault: app/secrets/prod/UP.enc.json: not signed", ProblemUnverified},
		{members.RecordPath(rec), "signed vault: " + members.RecordPath(rec) + ": signer " + c.m.ID + " is not a member", ProblemIgnoredRecord},
	}
	for i := range want {
		if probs[i] != want[i] {
			t.Errorf("problem %d:\n got %+v\nwant %+v", i, probs[i], want[i])
		}
	}
}

func TestVerifyAllCleanAndPending(t *testing.T) {
	f := newSignedFixture(t, "project")
	if p, err := f.open().VerifyAll(); err != nil || len(p) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	o, id := optedIn(t)
	probs, err := o.open(t, id, o.projects[0]).VerifyAll()
	if err != nil || len(probs) != 1 || probs[0].Kind != ProblemPendingMember || probs[0].Path != "machines/mach-b.json" {
		t.Fatalf("%+v %v", probs, err)
	}
}

func TestStaleSecretFromMergedBranch(t *testing.T) {
	f := newStaleFix(t, "project")
	st, err := f.open().StaleSecrets("prod")
	if err != nil || len(st) != 1 {
		t.Fatal(st, err)
	}
	id1, _ := sign.MasterKeyID(f.mk)
	got := st[0]
	if got.Key != "LATE" || got.KeyID != id1 || got.Path != "secrets/prod/LATE.enc.json" ||
		strings.Join(got.Holders, ",") != f.a.m.ID+","+f.b.m.ID {
		t.Fatalf("%+v", got)
	}
}

func TestRepairSecret(t *testing.T) {
	f := newStaleFix(t, "org")
	s := f.open()
	// The repairing machine recovers k1 from its own wrap in history.
	old, err := s.OpenOldWrap("prod", f.a.m.ID, f.oldWrap, f.a.ck, f.a.pq)
	if err != nil || !bytes.Equal(old, f.mk) {
		t.Fatal(err)
	}
	if bad, _ := s.RotatedAfterRemoval("prod", func() string { id, _ := sign.MasterKeyID(f.mk); return id }()); bad {
		t.Fatal("no removal happened")
	}
	w, err := s.RepairSecret("prod", "LATE", old, f.k2, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	s = f.open()
	if v, err := s.RevealSecret("prod", "LATE", f.k2); err != nil || v != "late-value" {
		t.Fatal(v, err)
	}
	if st, _ := s.StaleSecrets("prod"); len(st) != 0 {
		t.Fatal(st)
	}
	if p, _ := s.VerifyAll(); len(p) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestRepairRefusesWrongOldKey(t *testing.T) {
	f := newStaleFix(t, "project")
	_, err := f.open().RepairSecret("prod", "LATE", masterKey(t), f.k2, f.a.signer())
	if err == nil || !strings.Contains(err.Error(), "the old key is not the key this secret was encrypted with") {
		t.Fatalf("got %v", err)
	}
	if _, err := f.open().RepairSecret("prod", "API_KEY", f.mk, f.k2, f.a.signer()); err == nil {
		t.Fatal("repaired a current secret")
	}
}

func TestCheckOldWrapRefusesForgedHistory(t *testing.T) {
	f := newStaleFix(t, "org")
	s := f.open()
	id1, _ := sign.MasterKeyID(f.mk)
	if got, err := s.CheckOldWrap("prod", f.a.m.ID, f.oldWrap); err != nil || got != id1 {
		t.Fatal(got, err)
	}
	// The same content under another machine's name fails.
	if _, err := s.CheckOldWrap("prod", f.b.m.ID, f.oldWrap); err == nil {
		t.Fatal("moved wrap accepted")
	}
	// A forged "old" wrap: a fresh key, signed by a member and an env key that
	// is not in the keyinfo history.
	forgedES := &EnvState{Label: "app/prod", KeyID: id1, Older: map[string]sign.PublicKey{}}
	fake := masterKey(t)
	fid, _ := sign.MasterKeyID(fake)
	fek, _ := sign.EnvKeyFromMaster(fake)
	forgedES.KeyID, forgedES.Public = fid, fek.Public()
	data, err := s.wrapV3(f.a.m, "prod", fake, forgedES, f.b.signer())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckOldWrap("prod", f.a.m.ID, data); err == nil || !strings.Contains(err.Error(), "environment signature missing or wrong") {
		t.Fatalf("got %v", err)
	}
	// Relabelled with k1's ID: the env signature no longer matches.
	var m map[string]any
	json.Unmarshal(data, &m)
	m["key_id"] = id1
	relabelled, _ := json.Marshal(m)
	if _, err := s.CheckOldWrap("prod", f.a.m.ID, relabelled); err == nil {
		t.Fatal("relabelled wrap accepted")
	}
}

func TestRotatedAfterRemoval(t *testing.T) {
	f := newSignedFixture(t, "org")
	w, _ := f.open().PrepareRemoval(f.b.m.ID, f.a.signer())
	apply(t, w)
	k2 := masterKey(t)
	p, err := f.open().PrepareRevoke("prod", f.mk, k2, f.a.signer(), []string{f.b.m.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	id1, _ := sign.MasterKeyID(f.mk)
	if bad, err := f.open().RotatedAfterRemoval("prod", id1); err != nil || !bad {
		t.Fatal(bad, err)
	}
}

// Q9 (user ruling 2026-12-11): vault verify --fix never takes an old wrap on
// the word of a machine that has since been removed; re-grant or rotate.
func TestCheckOldWrapIgnoresRemovedSigner(t *testing.T) {
	f := newSignedFixture(t, "org")
	ws, err := f.open().RewrapExisting("prod", f.mk, f.b.signer())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws {
		apply(t, w)
	}
	byB := f.read(f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json"))
	if members.SigSigner(byB) != f.b.m.ID {
		t.Fatalf("wrap signed by %s, want %s", members.SigSigner(byB), f.b.m.ID)
	}
	if _, err := f.open().CheckOldWrap("prod", f.a.m.ID, byB); err != nil {
		t.Fatalf("member's wrap refused: %v", err)
	}
	rm, err := f.open().PrepareRemoval(f.b.m.ID, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, rm)
	_, err = f.open().CheckOldWrap("prod", f.a.m.ID, byB)
	if err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("removed signer's wrap: got %v", err)
	}
}
