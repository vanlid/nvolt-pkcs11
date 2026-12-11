package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// signedWithNewbie: signedPhone plus machine "newbie" granted (and vouched)
// by the laptop in "default".
func signedWithNewbie(t *testing.T) (*signedEnv, *identity) {
	t.Helper()
	e, pi := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	lapChange(t, e, "grant newbie", func(sv *vaultops.Signed) []vaultops.SignedWrite {
		ws, _, err := sv.Grant("default", "newbie", e.mk, e.lapSigner(), vouchCode(t, sv, "newbie"))
		if err != nil {
			t.Fatal(err)
		}
		return ws
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	return e, pi
}

func (e *signedEnv) lapPQ(t *testing.T) hybrid.PQKey {
	t.Helper()
	seed, err := seal.UnsealSeed(e.lapI.s, e.lapI.blob)
	if err != nil {
		t.Fatal(err)
	}
	pq, _, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return pq
}

func TestRevokeSignedRotate(t *testing.T) {
	e, pi := signedWithNewbie(t)
	if err := e.phone.Revoke(e.phID, "demo", "default", `["`+pi.id+`"]`, true); err == nil {
		t.Fatal("revoked itself")
	}
	if err := e.phone.Revoke(e.phID, "demo", "default", `["newbie"]`, true); err != nil {
		t.Fatal(err)
	}
	// still unlocked with the new key and the same signer
	if err := e.phone.Put(e.phID, "demo", "default", "AFTER", "rotated"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "revoke newbie"); err != nil {
		t.Fatal(err)
	}
	sv, d := laptopView(t, e)
	if _, err := os.Stat(filepath.Join(d, "demo", "wrapped_keys", "default", "newbie.json")); !os.IsNotExist(err) {
		t.Fatalf("newbie wrap: %v", err)
	}
	mk, err := sv.Unwrap("default", "laptop", e.lapI.ck, e.lapPQ(t))
	if err != nil || string(mk) == string(e.mk) {
		t.Fatalf("laptop unwrap of the new key: %v", err)
	}
	es, err := sv.EnvState("default")
	if id, _ := sign.MasterKeyID(mk); err != nil || es.KeyID != id {
		t.Fatalf("keyinfo %v", err)
	}
	for k, want := range map[string]string{"API_KEY": "v1", "AFTER": "rotated"} {
		if v, err := sv.RevealSecret("default", k, mk); err != nil || v != want {
			t.Fatalf("%s: %q %v", k, v, err)
		}
	}
	if ps, err := sv.VerifyAll(); err != nil || len(ps) != 0 {
		t.Fatalf("verify all %v %v", ps, err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "AFTER"); err != nil || v != "rotated" {
		t.Fatalf("phone %q %v", v, err)
	}
}

func TestRevokeSignedNoRotatePending(t *testing.T) {
	e, pi := signedWithNewbie(t)
	if err := e.phone.Revoke(e.phID, "demo", "default", `["newbie"]`, false); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "revoke newbie, no rotation"); err != nil {
		t.Fatal(err)
	}
	p := rotationPending(t, e.phone, e.phID)
	if !p.Pending || len(p.Removed) != 1 || p.Removed[0].MachineID != "newbie" || p.Removed[0].RemovedBy != pi.id {
		t.Fatalf("pending %+v", p)
	}
	sv, d := laptopView(t, e)
	entries, err := sv.RotationPending("default")
	if err != nil || len(entries) != 1 || entries[0].MachineID != "newbie" {
		t.Fatalf("laptop %v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(d, "demo", "wrapped_keys", "default", "newbie.json")); !os.IsNotExist(err) {
		t.Fatalf("newbie wrap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d, "demo", ".rotation-pending.json")); !os.IsNotExist(err) {
		t.Fatalf("unsigned pending file written: %v", err)
	}
	// a rotation clears it
	if err := e.phone.Revoke(e.phID, "demo", "default", `["laptop"]`, true); err != nil {
		t.Fatal(err)
	}
	if p := rotationPending(t, e.phone, e.phID); p.Pending {
		t.Fatalf("after rotation %+v", p)
	}
}

func TestRotationPendingSignedUnverifiedFile(t *testing.T) {
	e, _ := signedWithNewbie(t)
	if err := e.phone.Revoke(e.phID, "demo", "default", `["newbie"]`, false); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "revoke"); err != nil {
		t.Fatal(err)
	}
	remoteCommit(t, e.url, "forge pending", func(d string) {
		p := filepath.Join(d, "demo", "rotation-pending", "default.json")
		var m map[string]any
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(b, &m)
		m["removed"] = []any{}
		out, _ := json.Marshal(m)
		os.WriteFile(p, out, 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.RotationPending(e.phID, "demo", "default"); err == nil || !errors.Is(err, vaultops.ErrUnverified) {
		t.Fatalf("forged pending file: %v", err)
	}
}

// Unsigned revoke keeps writing the legacy pending file (regression).
func TestRevokeUnsignedUnchanged(t *testing.T) {
	e, x := setupRevoke(t)
	if err := e.phone.Revoke(e.phID, "demo", "default", `["`+x.id+`"]`, false); err != nil {
		t.Fatal(err)
	}
	dir := e.phone.repoDir(e.phID)
	if _, err := os.Stat(filepath.Join(dir, "demo", "rotation-pending")); !os.IsNotExist(err) {
		t.Fatalf("signed pending dir in an unsigned vault: %v", err)
	}
	if p := rotationPending(t, e.phone, e.phID); !p.Pending || p.Removed[0].MachineID != x.id {
		t.Fatalf("pending %+v", p)
	}
}
