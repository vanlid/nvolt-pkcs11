package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// rc2 item 25 B: Unwrap refuses a non-hybrid wrap where the vault demands a
// hybrid one; UnwrapForUpgrade (machine upgrade only) still reads it.

func requireRefused(t *testing.T, err error, machineID string) {
	t.Helper()
	if !errors.Is(err, ErrNonHybridWrap) {
		t.Fatalf("want ErrNonHybridWrap, got %v", err)
	}
	for _, want := range []string{"machine " + machineID, "pqvolt machine upgrade", "pqvolt rotate"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	}
}

func TestUnwrapV1RefusedUnderHybridPolicy(t *testing.T) {
	for _, withPQ := range []bool{false, true} {
		v := newOrgVault(t, "proj")
		f := rsaMachine(t, "r1", false)
		saveMachine(t, v, f.m)
		mk := masterKey(t)
		if err := v.WrapFor(f.m, "prod", mk, "x"); err != nil {
			t.Fatal(err)
		}
		if withPQ { // upgraded machine whose v1 wrap was never rewrapped
			addPQ(t, f)
			saveMachine(t, v, f.m)
		}
		setPolicy(t, v, "hybrid")
		_, err := v.Unwrap("prod", "r1", f.ck, f.pq)
		requireRefused(t, err, "r1")
		if !strings.Contains(err.Error(), "vault policy requires hybrid") {
			t.Fatalf("reason missing: %v", err)
		}
		got, err := v.UnwrapForUpgrade("prod", "r1", f.ck, f.pq)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("UnwrapForUpgrade: %v", err)
		}
	}
}

func TestUnwrapV1UnderMarker(t *testing.T) {
	v := newOrgVault(t, "proj")
	plain := rsaMachine(t, "plain", false)
	saveMachine(t, v, plain.m)
	up := rsaMachine(t, "up", false)
	saveMachine(t, v, up.m)
	mk := masterKey(t)
	for _, f := range []*fixture{plain, up} {
		if err := v.WrapFor(f.m, "prod", mk, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.ensureMarker(); err != nil {
		t.Fatal(err)
	}
	// pq-less RSA machine in a mixed (marker, policy v1) vault: still reads v1
	if got, err := v.Unwrap("prod", "plain", plain.ck, nil); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("pq-less v1 under marker: %v", err)
	}
	// the vault record says pq: refused
	addPQ(t, up)
	saveMachine(t, v, up.m)
	_, err := v.Unwrap("prod", "up", up.ck, nil)
	requireRefused(t, err, "up")
	// the caller holds a pq key although the record lost its pq block: refused
	up.m.PQ = nil
	saveMachine(t, v, up.m)
	_, err = v.Unwrap("prod", "up", up.ck, up.pq)
	requireRefused(t, err, "up")
	// machine record missing: fail closed
	if err := os.Remove(machinePath(v, "up")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Unwrap("prod", "up", up.ck, nil); !errors.Is(err, ErrNonHybridWrap) {
		t.Fatalf("missing record: %v", err)
	}
	if got, err := v.UnwrapForUpgrade("prod", "up", up.ck, nil); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("UnwrapForUpgrade: %v", err)
	}
}

// Hybrid wraps are unaffected by the policy and the marker.
func TestUnwrapHybridUnderHybridPolicy(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "h1", true)
	saveMachine(t, v, f.m)
	mk := masterKey(t)
	if err := v.WrapFor(f.m, "prod", mk, "x"); err != nil {
		t.Fatal(err)
	}
	setPolicy(t, v, "hybrid")
	if got, err := v.Unwrap("prod", "h1", f.ck, f.pq); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("hybrid under hybrid policy: %v", err)
	}
}

// rc2 item 25 F: a machine file whose id would escape the vault's
// directories stops ListMachines (and so every wrap) instead of being used
// in a path.
func TestListMachinesRefusesUnsafeID(t *testing.T) {
	for _, id := range []string{"../../evil", `a\b`, "x/y", "a..b", "ctl\x01"} {
		v := newOrgVault(t, "proj")
		f := rsaMachine(t, "ok-1", false)
		saveMachine(t, v, f.m)
		bad := rsaMachine(t, "bad", false)
		bad.m.ID = id
		b, _ := json.Marshal(bad.m)
		if err := os.WriteFile(machinePath(v, "bad"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := v.ListMachines(); err == nil || !strings.Contains(err.Error(), "bad.json") {
			t.Fatalf("%q: %v", id, err)
		}
		if err := v.RewrapExisting("prod", masterKey(t), "ok-1"); err == nil {
			t.Fatalf("%q: rewrap went ahead", id)
		}
	}
}

// rc2 item 25 review 3: a holder whose only wrap Unwrap would refuse does not
// count in HoldersAfter.
func TestHoldersAfterIgnoresRefusedWraps(t *testing.T) {
	v := newOrgVault(t, "proj")
	h := rsaMachine(t, "h1", true)
	r := rsaMachine(t, "r1", false)
	for _, f := range []*fixture{h, r} {
		saveMachine(t, v, f.m)
	}
	mk := masterKey(t)
	for _, f := range []*fixture{h, r} {
		if err := v.WrapFor(f.m, "prod", mk, "h1"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := v.HoldersAfter("prod", []string{"h1"}); err != nil || len(got) != 1 || got[0] != "r1" {
		t.Fatalf("policy v1: %v %v", got, err)
	}
	setPolicy(t, v, "hybrid")
	if got, err := v.HoldersAfter("prod", []string{"h1"}); err != nil || len(got) != 0 {
		t.Fatalf("policy hybrid: v1 holder counted: %v %v", got, err)
	}
	if got, err := v.HoldersAfter("prod", []string{"r1"}); err != nil || len(got) != 1 || got[0] != "h1" {
		t.Fatalf("policy hybrid, hybrid holder: %v %v", got, err)
	}
}
