package hybrid

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func newSeed32(t *testing.T) []byte {
	t.Helper()
	s := make([]byte, 32)
	if _, err := rand.Read(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSigningSeedRoundTrip(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) rsaFixture{"p256": newP256, "rsa": newRSA} {
		t.Run(name, func(t *testing.T) {
			f := mk(t)
			seed := newSeed32(t)
			s, err := WrapSigningSeed(f.rec, "m1", seed)
			if err != nil {
				t.Fatal(err)
			}
			if s.PQAlg != AlgMLKEM {
				t.Fatalf("pq alg %q", s.PQAlg)
			}
			got, err := UnwrapSigningSeed(s, "m1", f.ck, f.pq)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, seed) {
				t.Fatal("seed mismatch")
			}
		})
	}
}

func TestSigningSeedWrapIsNotMasterWrap(t *testing.T) {
	f := newP256(t)
	ctx := Context{MachineID: "m1"}
	seed := newSeed32(t)
	s, err := WrapSigningSeed(f.rec, "m1", seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(s, ctx, f.ck, f.pq); err == nil || err.Error() != "hybrid: authentication failed" {
		t.Fatalf("signing-seed wrap opened as a master-key wrap: %v", err)
	}
	mw, err := Wrap(f.rec, ctx, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapSigningSeed(mw, "m1", f.ck, f.pq); err == nil || err.Error() != "hybrid: authentication failed" {
		t.Fatalf("master-key wrap opened as a signing-seed wrap: %v", err)
	}
}

func TestSigningSeedBindsMachineID(t *testing.T) {
	f := newRSA(t)
	s, err := WrapSigningSeed(f.rec, "m1", newSeed32(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapSigningSeed(s, "m2", f.ck, f.pq); err == nil || err.Error() != "hybrid: authentication failed" {
		t.Fatalf("other machine ID: %v", err)
	}
}

func TestSigningSeedNeedsPQ(t *testing.T) {
	f := newP256(t)
	r := f.rec
	r.PQPub = nil
	if _, err := WrapSigningSeed(r, "m1", newSeed32(t)); err == nil || err.Error() != "hybrid: a signing seed needs an ML-KEM key" {
		t.Fatalf("err %v", err)
	}
	if _, err := WrapSigningSeed(f.rec, "m1", make([]byte, 31)); err == nil {
		t.Fatal("31-byte seed accepted")
	}
	// A wrap without a pq part is refused on the way in too.
	s, err := WrapSigningSeed(f.rec, "m1", newSeed32(t))
	if err != nil {
		t.Fatal(err)
	}
	s.PQAlg, s.PQCT = "", nil
	if _, err := UnwrapSigningSeed(s, "m1", f.ck, f.pq); err == nil || err.Error() != "hybrid: a signing seed needs an ML-KEM key" {
		t.Fatalf("classical-only wrap: %v", err)
	}
}

// TestWrapUnchangedByRefactor: Wrap/Unwrap still use the hybrid-v1 info
// prefix (the committed vectors in testdata/vectors are checked by
// pkg/core TestVectors*).
func TestWrapUnchangedByRefactor(t *testing.T) {
	f := newP256(t)
	mk := newSeed32(t)
	s, err := wrapWith(infoPrefix, f.rec, testCtx, mk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(s, testCtx, f.ck, f.pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("Unwrap of a wrapWith(infoPrefix) wrap: %v", err)
	}
}
