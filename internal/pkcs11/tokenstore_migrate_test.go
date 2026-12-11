package pkcs11

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLegacyPINScheme(t *testing.T) {
	cases := []struct {
		id   TokenIdentity
		want bool
	}{
		{TokenIdentity{Model: SealedWolfModel, Flags: CKF_USER_PIN_TO_BE_CHANGED}, true},
		// SO-only leftovers never get the full migration (LegacySOPINOnly).
		{TokenIdentity{Model: SealedWolfModel, Flags: CKF_SO_PIN_TO_BE_CHANGED}, false},
		{TokenIdentity{Model: SealedWolfModel, Flags: CKF_USER_PIN_INITIALIZED}, false},
		// another token that happens to ask for a PIN change is never migrated
		{TokenIdentity{Model: "SoftHSM v2", Flags: CKF_USER_PIN_TO_BE_CHANGED}, false},
	}
	for _, c := range cases {
		if got := c.id.LegacyPINScheme(); got != c.want {
			t.Errorf("%+v: got %v, want %v", c.id, got, c.want)
		}
	}
}

func TestLegacySOPINOnly(t *testing.T) {
	if !(TokenIdentity{Model: SealedWolfModel, Flags: CKF_SO_PIN_TO_BE_CHANGED}).LegacySOPINOnly() {
		t.Fatal("SO flag alone must be SO-only")
	}
	if (TokenIdentity{Model: SealedWolfModel, Flags: CKF_SO_PIN_TO_BE_CHANGED | CKF_USER_PIN_TO_BE_CHANGED}).LegacySOPINOnly() {
		t.Fatal("with the user flag it is the full migration")
	}
	if (TokenIdentity{Model: "x", Flags: CKF_SO_PIN_TO_BE_CHANGED}).LegacySOPINOnly() {
		t.Fatal("other modules never")
	}
}

func writeStore(t *testing.T, store string) {
	t.Helper()
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "wp11_token_0000000000000001"), []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The pre-migration backup is listed as pending (with the item 19 B backup)
// and deleted, with one line, by FinishMigrationBackup; --keep-backup keeps it.
func TestMigrationBackupLifetime(t *testing.T) {
	for _, keep := range []bool{false, true} {
		dir := t.TempDir()
		store := filepath.Join(dir, "pkcs11")
		writeStore(t, store)
		old := store + ".backup-wolfpkcs11-2.1-20261201"
		writeStore(t, old)
		if err := os.WriteFile(store+".backup-done", []byte(old+"\n2026-12-01T00:00:00Z\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest, err := migrationBackup(store, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		if want := store + ".backup-pre-tpmseal-20261205"; dest != want {
			t.Fatalf("backup %s, want %s", dest, want)
		}
		if b, err := os.ReadFile(filepath.Join(dest, "wp11_token_0000000000000001")); err != nil || string(b) != "legacy" {
			t.Fatalf("backup content: %q %v", b, err)
		}
		var out bytes.Buffer
		if err := finishMigrationBackupAt(store, keep, &out); err != nil {
			t.Fatal(err)
		}
		_, errNew := os.Stat(dest)
		_, errOld := os.Stat(old)
		if keep {
			if errNew != nil || errOld != nil || !strings.Contains(out.String(), "Kept") {
				t.Fatalf("keep: backups must stay (%v %v), out %q", errNew, errOld, out.String())
			}
		} else if errNew == nil || errOld == nil || !strings.Contains(out.String(), "Deleted") || strings.Count(out.String(), "\n") != 1 {
			t.Fatalf("both backups must be gone with one line: %v %v %q", errNew, errOld, out.String())
		}
		if _, err := os.Stat(store + migrationPending); err == nil {
			t.Fatal("pending file must be gone")
		}
		// A second call is a silent no-op.
		out.Reset()
		if err := finishMigrationBackupAt(store, keep, &out); err != nil || out.Len() != 0 {
			t.Fatalf("second finish: %v %q", err, out.String())
		}
	}
}

// Never delete a listed folder that is not a backup beside the store.
func TestFinishMigrationBackupRefusesForeignPath(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "pkcs11")
	writeStore(t, store)
	other := filepath.Join(dir, "precious")
	writeStore(t, other)
	if err := os.WriteFile(store+migrationPending, []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishMigrationBackupAt(store, false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected a refusal")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("foreign folder deleted")
	}
}

// Review rc1 L23: a pending entry that only looks like a backup by prefix
// ("<store>.backup-x/../..") is refused, not deleted.
func TestFinishMigrationBackupRefusesTraversal(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "tokens")
	victim := filepath.Join(dir, "victim")
	for _, d := range []string{store, store + ".backup-x", victim} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	evil := store + ".backup-x/../victim"
	if err := os.WriteFile(store+migrationPending, []byte(evil+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := finishMigrationBackupAt(store, false, io.Discard); err == nil {
		t.Fatal("traversal entry accepted")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim deleted: %v", err)
	}
}
