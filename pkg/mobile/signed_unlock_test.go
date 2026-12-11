package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// countingSealer counts Unseal calls (each one is a biometric prompt on a
// phone).
type countingSealer struct {
	Sealer
	n *atomic.Int32
}

func (s countingSealer) Unseal(p []byte) ([]byte, error) { s.n.Add(1); return s.Sealer.Unseal(p) }

// countingKey counts Recover calls (no prompt: the classical key needs no
// authentication of its own).
type countingKey struct {
	ClassicalKey
	n *atomic.Int32
}

func (k countingKey) Recover(ct []byte) ([]byte, error) {
	k.n.Add(1)
	return k.ClassicalKey.Recover(ct)
}

// lapChange makes a change as the laptop on a fresh clone of the remote:
// fn returns signed writes for the vault opened there (laptop trust store,
// pinned); they are applied, committed and pushed.
func lapChange(t *testing.T, e *signedEnv, msg string, fn func(sv *vaultops.Signed) []vaultops.SignedWrite) {
	t.Helper()
	lapChanges(t, e, msg, func(sv *vaultops.Signed) vaultops.Changes { return vaultops.Changes{Writes: fn(sv)} })
}

// lapChanges is lapChange for any vaultops.Changes (rotations, removals).
func lapChanges(t *testing.T, e *signedEnv, msg string, fn func(sv *vaultops.Signed) vaultops.Changes) {
	t.Helper()
	remoteCommit(t, e.url, msg, func(d string) {
		v, _ := signedCoreVault(d, e.layout)
		tr := trust.New("laptop")
		if err := tr.Pin(e.vaultID); err != nil {
			t.Fatal(err)
		}
		sv, err := vaultops.OpenSigned(v, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := vaultops.Apply(fn(sv)); err != nil {
			t.Fatal(err)
		}
	})
}

// grantPhone: the laptop grants (and so vouches for) the phone in "default".
func grantPhone(t *testing.T, e *signedEnv, pi *identity) {
	t.Helper()
	// The code the laptop's user confirms is the one the phone shows.
	code := ownCode(t, e.phone, e.phID, pi)
	lapChange(t, e, "grant phone", func(sv *vaultops.Signed) []vaultops.SignedWrite {
		ws, _, err := sv.Grant("default", pi.id, e.mk, e.lapSigner(), code)
		if err != nil {
			t.Fatal(err)
		}
		return ws
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
}

// signedPhone: a signed vault with the phone joined, granted and unlocked.
func signedPhone(t *testing.T, layout string) (*signedEnv, *identity) {
	t.Helper()
	e := setupSigned(t, layout)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	if err := e.phone.Unlock(e.phID, e.project, "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	return e, pi
}

func TestUnlockSignedOneUnseal(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	var unseals, recovers atomic.Int32
	s := countingSealer{pi.s, &unseals}
	ck := countingKey{pi.ck, &recovers}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, ck, s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 1 || recovers.Load() != 2 {
		t.Fatalf("unseal %d, recover %d", unseals.Load(), recovers.Load())
	}
	by, err := e.phone.signerFor(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	sv, _ := laptopView(t, e)
	k, ok := sv.State.KeyOf(pi.id)
	if !ok || !k.Equal(by.Key.Public()) || by.MachineID != pi.id {
		t.Fatal("unlocked signer is not the phone's member key")
	}
}

func TestUnlockSignedVerifiesWrap(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	// the phone's wrap gets the laptop wrap's env_sig (valid, other path)
	remoteCommit(t, e.url, "forge", func(d string) {
		dir := filepath.Join(d, "demo", "wrapped_keys", "default")
		var lapW, phW map[string]json.RawMessage
		b, _ := os.ReadFile(filepath.Join(dir, "laptop.json"))
		json.Unmarshal(b, &lapW)
		b, _ = os.ReadFile(filepath.Join(dir, pi.id+".json"))
		json.Unmarshal(b, &phW)
		phW["env_sig"] = lapW["env_sig"]
		out, _ := json.Marshal(phW)
		os.WriteFile(filepath.Join(dir, pi.id+".json"), out, 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob)
	if err == nil || !errors.Is(err, vaultops.ErrUnverified) || !strings.Contains(err.Error(), "demo/wrapped_keys/default/"+pi.id+".json") {
		t.Fatalf("forged wrap: %v", err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("stored after a failed unlock: %v", err)
	}
}

func TestLockWipesSigner(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	by, err := e.phone.signerFor(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := by.Key.Sign([]byte("x")); err != nil {
		t.Fatal(err)
	}
	e.phone.Lock()
	if _, err := by.Key.Sign([]byte("x")); err == nil {
		t.Fatal("held signer still signs after Lock")
	}
	if _, err := e.phone.signerFor(e.phID, "demo", "default"); !errors.Is(err, errLocked) {
		t.Fatalf("signer after Lock: %v", err)
	}
}

func TestDropRepoKeysWipesSigner(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	by, _ := e.phone.signerFor(e.phID, "demo", "default")
	e.phone.dropRepoKeys(e.phID)
	if _, err := by.Key.Sign([]byte("x")); err == nil {
		t.Fatal("signer survives dropRepoKeys")
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	by, _ = e.phone.signerFor(e.phID, "demo", "default")
	e.phone.dropKey(e.phID, "demo", "default")
	if _, err := by.Key.Sign([]byte("x")); err == nil {
		t.Fatal("signer survives dropKey")
	}
	// DiscardLocal drops the repo's keys (and signers) too
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	by, _ = e.phone.signerFor(e.phID, "demo", "default")
	if err := e.phone.DiscardLocal(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := by.Key.Sign([]byte("x")); err == nil {
		t.Fatal("signer survives DiscardLocal")
	}
	// a second Unlock of the same environment replaces (and wipes) the old one
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	old, _ := e.phone.signerFor(e.phID, "demo", "default")
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Key.Sign([]byte("x")); err == nil {
		t.Fatal("replaced signer still signs")
	}
}

// A pending/not-yet-vouched machine without a signing block unlocks for
// reading; it has no signer.
func TestUnlockSignedPendingWithoutSigningKey(t *testing.T) {
	e := setupOrg(t, true)
	mk, _, _ := e.lap.masterKey(e.lapID, "demo", "default")
	id, _ := optInRemote(t, e.url, mk)
	pi := e.phoneI
	e.phone.Sync(e.phID)
	if err := e.phone.TrustVault(e.phID, id, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.signerFor(e.phID, "demo", "default"); !errors.Is(err, errSignerMissing) {
		t.Fatalf("signer: %v", err)
	}
	// after TrustVault published the key, the next unlock opens it
	if err := e.phone.TrustVault(e.phID, id, pi.id); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	by, err := e.phone.signerFor(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(fresh(t, e.url), "machines", pi.id+".json"))
	_, pub, err := members.VerifyMachineFile(b, pi.id, id)
	if err != nil || !pub.Equal(by.Key.Public()) {
		t.Fatalf("signer is not the published key: %v", err)
	}
}

func TestUnlockUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	var unseals, recovers atomic.Int32
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, countingKey{pi.ck, &recovers}, countingSealer{pi.s, &unseals}, pi.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 1 || recovers.Load() != 1 {
		t.Fatalf("unseal %d, recover %d", unseals.Load(), recovers.Load())
	}
	if _, err := e.phone.signerFor(e.phID, "demo", "default"); !errors.Is(err, errSignerMissing) {
		t.Fatalf("unsigned vault has a signer: %v", err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal %q %v", v, err)
	}
}
