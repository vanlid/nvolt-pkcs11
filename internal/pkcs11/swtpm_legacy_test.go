//go:build linux && pkcs11

package pkcs11

// rc2 item 24 C: a token store written by the REAL released p11/rc1 module
// (wolfpkcs11-tpm-linux-<arch>.so from the v1.0.25.2-rc1 release; Linux
// scrypt PIN scheme) is migrated by this build at the first login:
//   - a wrong PIN changes nothing (normal failure, store files untouched,
//     still legacy, no backup);
//   - a failure injected after the backup leaves the store as it was;
//   - a migration killed at random points leaves a store that still opens
//     with the PIN (old or new scheme, never neither);
//   - the migration keeps every object (same AES key) and marks the store;
//     the next open is on the sealed scheme;
//   - a new PIN chosen during the migration works, the old one does not;
//   - the backup taken before the 2.2 module touched the store opens with
//     the old module.
// The rc1 module is built for /dev/tpmrm0; scripts/testdata/devtpm-shim.c
// (LD_PRELOAD) connects it to swtpm. Each module runs in its own child
// process (TestSwtpmLegacyHelper). Needs NVOLT_RC1_MODULE and
// NVOLT_TPM_SHIM (scripts/swtpm-ci-tests.sh legacy sets both).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

const legacyAESLabel = "nvolt-pq-seal-legacy"

var legacyPlain = []byte("item24-legacy-store-check")

// TestSwtpmLegacyHelper is the child process: NVOLT_LEGACY_HELPER = create |
// check | wrong, module NVOLT_HELPER_MODULE, store WOLFPKCS11_TOKEN_PATH.
func TestSwtpmLegacyHelper(t *testing.T) {
	cmd := os.Getenv("NVOLT_LEGACY_HELPER")
	if cmd == "" {
		t.Skip("child process of TestSwtpmLegacyRc1Migration")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := legacyHelper(cmd); err != nil {
		fmt.Printf("HELPER-ERROR=%v\n", err)
		os.Exit(3)
	}
	os.Exit(0)
}

func legacyHelper(cmd string) error {
	path := os.Getenv("NVOLT_HELPER_MODULE")
	pin := os.Getenv("NVOLT_HELPER_PIN")
	toks, err := ListTokensAndKeys(path)
	if err != nil || len(toks) == 0 {
		return fmt.Errorf("list: %v (%d tokens)", err, len(toks))
	}
	label := toks[0].Label
	m, err := Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	if cmd == "create" {
		if so := os.Getenv("NVOLT_HELPER_SO_PIN"); so != "" {
			// SO PIN different from the user PIN.
			if err := m.initialize(); err != nil {
				return err
			}
			slot, _, err := m.findSlot(label)
			if err != nil {
				return err
			}
			if err := m.initToken(slot, label, so); err != nil {
				return err
			}
			s := &Session{m: m, slot: slot}
			if err := s.reopen(true); err != nil {
				return err
			}
			if rv := s.loginAs(CKU_SO, so); rv != CKR_OK {
				return ckErr("C_Login(SO)", rv)
			}
			buf, ptr := pinBuf(pin)
			rv := rvOf(m.call(idxInitPIN, s.handle, ptr, uintptr(len(pin))))
			clear(buf)
			_ = s.logoutRaw()
			_ = s.Close()
			if rv != CKR_OK {
				return ckErr("C_InitPIN", rv)
			}
		} else if _, err := m.EnsureTokenInitialized(label, pin, nil); err != nil {
			return err
		}
	}
	id, _ := m.TokenIdentity(label)
	fmt.Printf("LEGACY=%v\nSOLEGACY=%v\nMODEL=%s\n", id.LegacyPINScheme(), id.LegacySOPINOnly(), id.Model)
	s, err := m.OpenSessionRW(label)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if os.Getenv("NVOLT_HELPER_NO_CHOOSER") == "" {
		ChooseMigrationPIN = func(p string) (string, string, error) { return p, "", nil }
	}
	if np := os.Getenv("NVOLT_HELPER_NEW_PIN"); np != "" {
		ChooseMigrationPIN = func(string) (string, string, error) { return np, "", nil }
	}
	if os.Getenv("NVOLT_HELPER_FAIL") != "" {
		ChooseMigrationPIN = func(string) (string, string, error) { return "", "", errors.New("injected failure") }
	}
	if cmd == "wrong" {
		err := s.Login("wrong-pin-0000")
		fmt.Printf("WRONG=%v\n", err)
		return nil
	}
	if err := s.Login(pin); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	if mig := TakeMigration(); mig != nil {
		fmt.Printf("MIGRATED=true\nBACKUP=%s\n", mig.Backup)
	}
	if cmd == "create" {
		if _, err := s.GenerateAESKey(legacyAESLabel, 256); err != nil {
			return err
		}
		if _, err := s.GenerateRSAKeyPair("legacy-rsa", []byte{0x24, 0x0c}, 2048); err != nil {
			return err
		}
	}
	key, found, err := s.FindSecretKey(legacyAESLabel)
	if err != nil || !found {
		return fmt.Errorf("find AES key: found=%v err=%v", found, err)
	}
	ct, err := s.EncryptAESGCM(key, make([]byte, 12), nil, legacyPlain)
	if err != nil {
		return err
	}
	fmt.Printf("CT=%x\n", ct)
	return nil
}

type helperOut map[string]string

func runLegacyHelper(t *testing.T, cmd, module, store string, extra ...string) (helperOut, error) {
	t.Helper()
	c, out, _ := startLegacyHelper(t, cmd, module, store, extra...)
	err := c.Wait()
	return parseHelper(out.String()), helperErr(err, out.String())
}

func startLegacyHelper(t *testing.T, cmd, module, store string, extra ...string) (*exec.Cmd, *bytes.Buffer, error) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run", "^TestSwtpmLegacyHelper$", "-test.count=1")
	env := []string{"NVOLT_LEGACY_HELPER=" + cmd, "NVOLT_HELPER_MODULE=" + module,
		"NVOLT_HELPER_PIN=" + os.Getenv("NVOLT_SWTPM_PIN"), "WOLFPKCS11_TOKEN_PATH=" + store, "NVOLT_SHIM_TPM_PORT=2321"}
	if module == os.Getenv("NVOLT_RC1_MODULE") {
		env = append(env, "LD_PRELOAD="+os.Getenv("NVOLT_TPM_SHIM"))
	}
	c.Env = append(append(os.Environ(), env...), extra...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	return c, &out, nil
}

func helperErr(err error, out string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%v\n%s", err, out)
}

func parseHelper(s string) helperOut {
	o := helperOut{"_raw": s}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && regexp.MustCompile(`^[A-Z-]+$`).MatchString(k) {
			o[k] = strings.TrimSpace(v)
		}
	}
	return o
}

// storeDigest hashes the wolfPKCS11 record files of a store.
func storeDigest(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "wp11_") && !strings.HasPrefix(e.Name(), "wp11_txn_") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(h, "%s:%d:", n, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func flushSwtpm() {
	for _, f := range []string{"-t", "-l", "-s"} {
		_ = exec.Command("tpm2_flushcontext", "-T", swtpmTCTI, f).Run()
	}
}

// legacyStoreDir is a short store path (the 2.2 module needs <= 64 bytes).
func legacyStoreDir(t *testing.T, name string) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	st := filepath.Join(d, name)
	if err := os.MkdirAll(st, 0o700); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSwtpmLegacyRc1Migration(t *testing.T) {
	rc1, shim := os.Getenv("NVOLT_RC1_MODULE"), os.Getenv("NVOLT_TPM_SHIM")
	if rc1 == "" || shim == "" {
		t.Skip("needs NVOLT_RC1_MODULE and NVOLT_TPM_SHIM (scripts/swtpm-ci-tests.sh legacy)")
	}
	cur := swtpmModulePathFromEnv(t)

	// 1. The real rc1 module writes a token store: init, AES seal key, RSA key.
	legacy := legacyStoreDir(t, "pkcs11")
	o, err := runLegacyHelper(t, "create", rc1, legacy)
	if err != nil {
		t.Fatalf("rc1 create: %v", err)
	}
	ctRC1 := o["CT"]
	if ctRC1 == "" {
		t.Fatalf("rc1 create printed no ciphertext: %v", o)
	}
	pristine := legacyStoreDir(t, "pristine")
	copyDir(t, legacy, pristine)
	fresh := func(name string) string {
		d := legacyStoreDir(t, name)
		copyDir(t, pristine, d)
		return d
	}

	// 2. Wrong PIN on the legacy store: normal failure, no migration (the
	// module records the failed attempt, as it always did, and the 2.2
	// module's first open converts the 2.1 records after the item 19 B
	// backup; the PIN scheme and the keys stay as they were).
	stillLegacy := func(st, what string) {
		t.Helper()
		ents, _ := os.ReadDir(st)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "wp11_sealkey_") {
				t.Fatalf("%s: the store has a sealed key record", what)
			}
		}
		if m, _ := filepath.Glob(st + migrationInfix + "*"); len(m) != 0 && what == "wrong PIN" {
			t.Fatalf("%s made a migration backup: %v", what, m)
		}
	}
	{
		st := fresh("pkcs11")
		o, err := runLegacyHelper(t, "wrong", cur, st)
		if err != nil {
			t.Fatalf("wrong-PIN run: %v", err)
		}
		if o["LEGACY"] != "true" || !strings.Contains(o["WRONG"], "CKR_PIN_INCORRECT") {
			t.Fatalf("wrong PIN on the legacy store: %v", o)
		}
		stillLegacy(st, "wrong PIN")
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_FAIL=1")
		if err == nil || !strings.Contains(err.Error(), "injected failure") {
			t.Fatalf("injected failure after the backup: %v %v", err, o)
		}
		stillLegacy(st, "injected failure")
		// Review 7: a login without the migration flow (pkcs11 generate/
		// import, dev tools) is refused with a message, never a silent
		// migration.
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_NO_CHOOSER=1")
		if err == nil || !strings.Contains(err.Error(), "pqvolt pkcs11 set-pin") {
			t.Fatalf("login without the migration flow: %v %v", err, o)
		}
		stillLegacy(st, "login without the migration flow")
		// Both leave a store that still opens with the PIN, still legacy.
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_FAIL=1")
		if o["LEGACY"] != "true" {
			t.Fatalf("after a wrong PIN and a failed migration the store is not legacy any more: %v %v", err, o)
		}
	}

	// 3. Killed migrations: the store opens afterwards (old or new scheme).
	// The window of the C_SetPIN store pass is a few ms somewhere in the
	// first ~100 ms of the child, so step finely through it.
	states := map[string]int{}
	for ms := 0; ms <= 100; ms += 4 {
		d := time.Duration(ms) * time.Millisecond
		st := fresh("pkcs11")
		c, _, _ := startLegacyHelper(t, "check", cur, st)
		time.Sleep(d)
		_ = c.Process.Kill()
		_ = c.Wait()
		flushSwtpm()
		o, err := runLegacyHelper(t, "check", cur, st)
		if err != nil || o["CT"] != ctRC1 {
			t.Fatalf("store after a migration killed at %v: %v %v", d, err, o)
		}
		t.Logf("killed at %v: reopened (was legacy=%s, migrated now=%s)", d, o["LEGACY"], o["MIGRATED"])
		states["legacy="+o["LEGACY"]]++
	}
	t.Logf("after the kills: %v (legacy=true: the kill came before the migration committed)", states)

	// 3b. Review 3: two processes start the first login at the same time.
	// The built-in module holds the token store lock from Open to Close, so
	// the second waits before its C_Initialize, then loads the migrated store
	// and logs in on the new scheme: exactly one migration, same key.
	for round := 0; round < 3; round++ {
		st := fresh("pkcs11")
		c1, out1, _ := startLegacyHelper(t, "check", cur, st)
		c2, out2, _ := startLegacyHelper(t, "check", cur, st)
		e1, e2 := c1.Wait(), c2.Wait()
		o1, o2 := parseHelper(out1.String()), parseHelper(out2.String())
		if e1 != nil || e2 != nil || o1["CT"] != ctRC1 || o2["CT"] != ctRC1 {
			t.Fatalf("concurrent first logins (round %d): %v %v\n%s\n%s", round, e1, e2, out1, out2)
		}
		if n := strings.Count(o1["MIGRATED"]+o2["MIGRATED"], "true"); n != 1 {
			t.Fatalf("concurrent first logins (round %d): %d migrations, want exactly 1", round, n)
		}
		o, err := runLegacyHelper(t, "check", cur, st)
		if err != nil || o["LEGACY"] != "false" || o["CT"] != ctRC1 {
			t.Fatalf("after the concurrent logins (round %d): %v %v", round, err, o)
		}
	}

	// 4. The migration: same objects, then the sealed scheme.
	o, err = runLegacyHelper(t, "check", cur, legacy)
	if err != nil {
		t.Fatalf("migrating open: %v", err)
	}
	if o["LEGACY"] != "true" || o["MIGRATED"] != "true" || o["CT"] != ctRC1 || o["MODEL"] != SealedWolfModel {
		t.Fatalf("migration: %v (want legacy before, migrated, same AES key)", o)
	}
	backup := o["BACKUP"]
	o, err = runLegacyHelper(t, "check", cur, legacy)
	if err != nil || o["LEGACY"] != "false" || o["MIGRATED"] != "" || o["CT"] != ctRC1 {
		t.Fatalf("open after migration: %v %v", err, o)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("migration backup %s: %v", backup, err)
	}

	// 5. A new PIN chosen during the migration.
	{
		st := fresh("pkcs11")
		const newPIN = "item24-new-pin"
		o, err := runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_NEW_PIN="+newPIN)
		if err != nil || o["MIGRATED"] != "true" || o["CT"] != ctRC1 {
			t.Fatalf("migration with a new PIN: %v %v", err, o)
		}
		if _, err := runLegacyHelper(t, "check", cur, st); err == nil {
			t.Fatal("the old PIN still opens the store migrated to a new PIN")
		}
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_PIN="+newPIN)
		if err != nil || o["CT"] != ctRC1 {
			t.Fatalf("new PIN after migration: %v %v", err, o)
		}
	}

	// 5b. SO PIN different from the user PIN (rc2 review item 1): the user
	// is migrated to a new PIN that equals the SO PIN, the SO step (with the
	// OLD user PIN) is skipped once and never retried; later logins get no
	// migration, no PIN prompt and no rotation; with the skip marker removed
	// the SO step finishes with the CURRENT PIN.
	{
		const soPIN = "item24-so-pin"
		st := legacyStoreDir(t, "pkcs11")
		if _, err := runLegacyHelper(t, "create", rc1, st, "NVOLT_HELPER_SO_PIN="+soPIN); err != nil {
			t.Fatalf("rc1 create with a separate SO PIN: %v", err)
		}
		o, err := runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_NEW_PIN="+soPIN)
		if err != nil || o["MIGRATED"] != "true" || !strings.Contains(o["_raw"], "SO PIN differs") {
			t.Fatalf("migration with a differing SO PIN: %v %v", err, o)
		}
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_PIN="+soPIN, "NVOLT_HELPER_NEW_PIN=never-used")
		if err != nil || o["MIGRATED"] != "" || o["LEGACY"] != "false" || o["SOLEGACY"] != "true" ||
			strings.Contains(o["_raw"], "Migrated") || strings.Contains(o["_raw"], "SO PIN") {
			t.Fatalf("SO-only store: must open with the current PIN, no migration, no SO retry: %v %v", err, o)
		}
		if err := os.Remove(st + soSkippedSuffix); err != nil {
			t.Fatal(err)
		}
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_PIN="+soPIN)
		if err != nil || !strings.Contains(o["_raw"], "Finished the TPM token migration (SO PIN)") {
			t.Fatalf("finishing the SO step with the current PIN: %v %v", err, o)
		}
		o, err = runLegacyHelper(t, "check", cur, st, "NVOLT_HELPER_PIN="+soPIN)
		if err != nil || o["SOLEGACY"] != "false" || o["LEGACY"] != "false" {
			t.Fatalf("after the SO step: %v %v", err, o)
		}
	}

	// 6. The old module opens the backup of the untouched rc1 store (item
	// 19 B, taken before the 2.2 module first opened it) and the migration
	// backup if the 2.2 module had not rewritten the store before it.
	done, _ := os.ReadFile(legacy + ".backup-done")
	backup19, _, _ := strings.Cut(string(done), "\n")
	opened := 0
	for _, b := range []string{backup19, backup} {
		if b == "" {
			continue
		}
		cp := legacyStoreDir(t, "bk")
		copyDir(t, b, cp)
		o, err := runLegacyHelper(t, "check", rc1, cp)
		ok := err == nil && o["CT"] == ctRC1
		if ok {
			opened++
		}
		t.Logf("rc1 module on backup %s: opens=%v (%v)", b, ok, err)
	}
	if opened == 0 {
		t.Fatal("no backup of the pre-migration store opens with the rc1 module")
	}
}
