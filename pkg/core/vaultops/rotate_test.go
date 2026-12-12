package vaultops

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// rotFixture: org vault "app", env prod, machines a (rsa+pq) and b (rsa),
// both with access, plus c registered without access; three secrets.
type rotFixture struct {
	v       Vault
	a, b, c *fixture
	oldKey  []byte
	values  map[string]string
}

func sealSecret(t *testing.T, key []byte, value string) []byte {
	t.Helper()
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	b, _ := json.MarshalIndent(&types.EncryptedSecret{
		Version: 2,
		Data:    base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, []byte(value), nil)),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
	}, "", "  ")
	return b
}

func openSecret(key, data []byte) (string, error) {
	var es types.EncryptedSecret
	if err := json.Unmarshal(data, &es); err != nil {
		return "", err
	}
	ct, _ := base64.StdEncoding.DecodeString(es.Data)
	nonce, _ := base64.StdEncoding.DecodeString(es.Nonce)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	pt, err := gcm.Open(nil, nonce, ct, nil)
	return string(pt), err
}

func newRotFixture(t *testing.T) *rotFixture {
	t.Helper()
	f := &rotFixture{v: newOrgVault(t, "app"), oldKey: masterKey(t),
		values: map[string]string{"A": "1", "B": "2", "C": "3"}}
	f.a, f.b, f.c = rsaMachine(t, "a", true), rsaMachine(t, "b", false), rsaMachine(t, "c", false)
	for _, m := range []*fixture{f.a, f.b, f.c} {
		saveMachine(t, f.v, m.m)
	}
	if err := f.v.WrapAll([]*types.MachineInfo{f.a.m, f.b.m}, "prod", f.oldKey, "a"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.v.SecretsDir, "prod")
	os.MkdirAll(dir, 0o755)
	for k, val := range f.values {
		if err := os.WriteFile(filepath.Join(dir, k+".enc.json"), sealSecret(t, f.oldKey, val), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestCoreRotate(t *testing.T) {
	f := newRotFixture(t)
	stale := filepath.Join(f.v.WrappedKeysDir, "prod", "gone.json") // machine removed from machines/
	staleData, _ := os.ReadFile(wrapPath(f.v, "prod", "b"))
	os.WriteFile(stale, staleData, 0o644)
	notSecret := filepath.Join(f.v.SecretsDir, "prod", "README")
	os.WriteFile(notSecret, []byte("x"), 0o644)

	newKey := masterKey(t)
	p, err := f.v.PrepareRotate("prod", f.oldKey, newKey, "a")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Machines(), ","); got != "a,b" {
		t.Fatalf("machines %s, want a,b", got)
	}
	if got := strings.Join(p.Stale(), ","); got != "gone" || p.Secrets() != 3 {
		t.Fatalf("stale %q secrets %d", got, p.Secrets())
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*fixture{f.a, f.b} {
		got, err := f.v.Unwrap("prod", m.m.ID, m.ck, m.pq)
		if err != nil || !bytes.Equal(got, newKey) {
			t.Fatalf("%s: new key not unwrapped: %v", m.m.ID, err)
		}
	}
	if wrapVersion(mustRead(t, wrapPath(f.v, "prod", "a"))) != 2 || exists(wrapPath(f.v, "prod", "c")) {
		t.Fatal("a must get v2, c no wrap")
	}
	for k, val := range f.values {
		data := mustRead(t, filepath.Join(f.v.SecretsDir, "prod", k+".enc.json"))
		if got, err := openSecret(newKey, data); err != nil || got != val {
			t.Fatalf("%s: %q %v", k, got, err)
		}
		if _, err := openSecret(f.oldKey, data); err == nil {
			t.Fatalf("%s still opens with old key", k)
		}
	}
	if !bytes.Equal(mustRead(t, stale), staleData) || string(mustRead(t, notSecret)) != "x" {
		t.Fatal("stale wrap / non-secret file changed")
	}
	var ki types.KeyInfo
	if err := json.Unmarshal(mustRead(t, filepath.Join(filepath.Dir(f.v.SecretsDir), KeyInfoFileName)), &ki); err != nil || ki.Version != 2 {
		t.Fatalf("keyinfo %+v %v", ki, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Refusals happen in PrepareRotate: nothing written.
func TestCoreRotateRefusalsWriteNothing(t *testing.T) {
	f := newRotFixture(t)
	root := filepath.Dir(f.v.MachinesDir)
	before := snapshot(t, root)
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: want an error", name)
		}
		after := snapshot(t, root)
		if len(after) != len(before) {
			t.Fatalf("%s: file set changed", name)
		}
		for p, b := range before {
			if after[p] != b {
				t.Fatalf("%s: changed %s", name, p)
			}
		}
	}
	check("wrong old key", f.v.Rotate("prod", masterKey(t), masterKey(t), "a"))
	check("same key", f.v.Rotate("prod", f.oldKey, f.oldKey, "a"))
	check("short key", f.v.Rotate("prod", f.oldKey, []byte("short"), "a"))
	check("no access env", f.v.Rotate("dev", f.oldKey, masterKey(t), "a"))
	check("bad env", f.v.Rotate("../x", f.oldKey, masterKey(t), "a"))

	if err := model.SavePolicy(root, model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	before = snapshot(t, root)
	err := f.v.Rotate("prod", f.oldKey, masterKey(t), "a")
	check("hybrid policy, b without pq", err)
	if !strings.Contains(err.Error(), "b needs `pqvolt machine upgrade`") {
		t.Fatalf("refusal %q", err)
	}
}

// A rename failure in phase 2 restores every replaced file.
func TestCoreRotateRenameFailureRestores(t *testing.T) {
	f := newRotFixture(t)
	root := filepath.Dir(f.v.MachinesDir)
	before := snapshot(t, root)
	n := 0
	rename = func(a, b string) error {
		if n++; n == 5 { // after the 3 secrets and 1 wrap
			return errors.New("injected")
		}
		return os.Rename(a, b)
	}
	defer func() { rename = os.Rename }()
	p, err := f.v.PrepareRotate("prod", f.oldKey, masterKey(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("want injected failure, got %v", err)
	}
	after := snapshot(t, root)
	if len(after) != len(before) {
		t.Fatalf("file set changed: %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}

// A crash at any point of phase 2 leaves each secret readable by each
// machine with access, via its wrap in place or its .rotate.tmp file.
func TestCoreRotateCrashLeavesRecoverableState(t *testing.T) {
	for crashAt := 1; crashAt <= 7; crashAt++ { // 3 secrets, 2 wraps, keyinfo, +1 = no crash
		f := newRotFixture(t)
		root := filepath.Dir(f.v.MachinesDir)
		before := snapshot(t, root)
		newKey := masterKey(t)
		p, err := f.v.PrepareRotate("prod", f.oldKey, newKey, "a")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		rename = func(a, b string) error {
			if n++; n == crashAt {
				panic("crash")
			}
			return os.Rename(a, b)
		}
		func() {
			defer func() { _ = recover() }()
			_ = ApplyRotations(p)
		}()
		rename = os.Rename

		for _, m := range []*fixture{f.a, f.b} {
			keys := map[string][]byte{}
			for _, suffix := range []string{"", rotateTmpSuffix, rotateOldSuffix} {
				src := wrapPath(f.v, "prod", m.m.ID) + suffix
				if !exists(src) {
					continue
				}
				tmpV := f.v
				dir := t.TempDir()
				tmpV.WrappedKeysDir = dir
				os.MkdirAll(filepath.Join(dir, "prod"), 0o755)
				os.WriteFile(filepath.Join(dir, "prod", m.m.ID+".json"), mustRead(t, src), 0o644)
				k, err := tmpV.Unwrap("prod", m.m.ID, m.ck, m.pq)
				if err != nil {
					t.Fatalf("crash %d: %s%s: %v", crashAt, m.m.ID, suffix, err)
				}
				keys[suffix] = k
			}
			for name, val := range f.values {
				data := mustRead(t, filepath.Join(f.v.SecretsDir, "prod", name+".enc.json"))
				ok := false
				for _, k := range keys {
					if got, err := openSecret(k, data); err == nil && got == val {
						ok = true
					}
				}
				if !ok {
					t.Fatalf("crash at rename %d: %s cannot open %s", crashAt, m.m.ID, name)
				}
			}
		}
		if crashAt <= 6 { // crashed: the recovery hint gives back the old vault
			applyRecoveryHint(t, root)
			after := snapshot(t, root)
			for path, b := range before {
				if after[path] != b {
					t.Fatalf("crash %d: recovery did not restore %s", crashAt, path)
				}
			}
		}
	}
}

// --all-envs: two plans applied as one unit, one keyinfo bump.
func TestCoreApplyRotationsSeveralEnvs(t *testing.T) {
	f := newRotFixture(t)
	devKey := masterKey(t)
	if err := f.v.WrapAll([]*types.MachineInfo{f.a.m}, "dev", devKey, "a"); err != nil {
		t.Fatal(err)
	}
	n1, n2 := masterKey(t), masterKey(t)
	p1, err := f.v.PrepareRotate("prod", f.oldKey, n1, "a")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := f.v.PrepareRotate("dev", devKey, n2, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p1, p1); err == nil {
		t.Fatal("duplicate env must be refused")
	}
	if err := ApplyRotations(p1, p2); err != nil {
		t.Fatal(err)
	}
	if k, err := f.v.Unwrap("dev", "a", f.a.ck, f.a.pq); err != nil || !bytes.Equal(k, n2) {
		t.Fatalf("dev: %v", err)
	}
	var ki types.KeyInfo
	json.Unmarshal(mustRead(t, f.v.KeyInfoPath()), &ki)
	if ki.Version != 2 || len(ki.RotationHistory) != 1 || !strings.Contains(ki.RotationHistory[0], "envs=prod,dev") {
		t.Fatalf("keyinfo %+v", ki)
	}
}

// keysOnDisk unwraps every copy of m's wrap in env (in place, .rotate.tmp,
// .rotate.old) and returns the master keys found.
func keysOnDisk(t *testing.T, v Vault, env string, m *fixture) [][]byte {
	t.Helper()
	var keys [][]byte
	for _, suffix := range []string{"", rotateTmpSuffix, rotateOldSuffix} {
		src := wrapPath(v, env, m.m.ID) + suffix
		if !exists(src) {
			continue
		}
		tv := v
		tv.WrappedKeysDir = t.TempDir()
		os.MkdirAll(filepath.Join(tv.WrappedKeysDir, env), 0o755)
		os.WriteFile(filepath.Join(tv.WrappedKeysDir, env, m.m.ID+".json"), mustRead(t, src), 0o644)
		k, err := tv.Unwrap(env, m.m.ID, m.ck, m.pq)
		if err != nil {
			t.Fatalf("%s%s: %v", m.m.ID, suffix, err)
		}
		keys = append(keys, k)
	}
	return keys
}

// applyRecoveryHint does what RecoveryHint tells the user.
func applyRecoveryHint(t *testing.T, root string) {
	t.Helper()
	var olds, tmps []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if strings.HasSuffix(p, rotateOldSuffix) {
				olds = append(olds, p)
			}
			if strings.HasSuffix(p, rotateTmpSuffix) {
				tmps = append(tmps, p)
			}
		}
		return nil
	})
	for _, p := range olds {
		if err := os.Rename(p, strings.TrimSuffix(p, rotateOldSuffix)); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range tmps {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// A phase-2 rename failure followed by a failing restore (ENOSPC, read-only
// FS...) must not delete staged files: every secret stays readable by each
// machine from some wrap on disk, writers refuse until recovery, and the
// recovery hint gives back the vault as it was.
func TestCoreRotateRestoreFailureKeepsSecretsReadable(t *testing.T) {
	const nWrites = 6 // 3 secrets, 2 wraps, keyinfo (marker already present)
	for failAt := 2; failAt <= nWrites; failAt++ {
		for restoreFailAt := 1; restoreFailAt < failAt; restoreFailAt++ {
			f := newRotFixture(t)
			root := filepath.Dir(f.v.MachinesDir)
			before := snapshot(t, root)
			p, err := f.v.PrepareRotate("prod", f.oldKey, masterKey(t), "a")
			if err != nil {
				t.Fatal(err)
			}
			n, r := 0, 0
			rename = func(a, b string) error {
				if strings.HasSuffix(a, rotateOldSuffix) {
					if r++; r >= restoreFailAt {
						return errors.New("injected restore failure")
					}
					return os.Rename(a, b)
				}
				if n++; n == failAt {
					return errors.New("injected")
				}
				return os.Rename(a, b)
			}
			err = ApplyRotations(p)
			rename = os.Rename
			if err == nil || !strings.Contains(err.Error(), rotateOldSuffix) {
				t.Fatalf("fail %d/%d: want error with recovery hint, got %v", failAt, restoreFailAt, err)
			}
			for _, m := range []*fixture{f.a, f.b} {
				keys := keysOnDisk(t, f.v, "prod", m)
				for name, val := range f.values {
					data := mustRead(t, filepath.Join(f.v.SecretsDir, "prod", name+".enc.json"))
					ok := false
					for _, k := range keys {
						if got, err := openSecret(k, data); err == nil && got == val {
							ok = true
						}
					}
					if !ok {
						t.Fatalf("fail %d/%d: %s cannot open %s from any wrap on disk", failAt, restoreFailAt, m.m.ID, name)
					}
				}
			}
			if _, err := f.v.PrepareRotate("prod", f.oldKey, masterKey(t), "a"); err == nil || !strings.Contains(err.Error(), "interrupted") {
				t.Fatalf("fail %d/%d: rotate with leftovers must be refused, got %v", failAt, restoreFailAt, err)
			}
			applyRecoveryHint(t, root)
			after := snapshot(t, root)
			for path, b := range before {
				if after[path] != b {
					t.Fatalf("fail %d/%d: recovery did not restore %s", failAt, restoreFailAt, path)
				}
			}
			for path := range after {
				if _, ok := before[path]; !ok && filepath.Base(path) != KeyInfoFileName {
					t.Fatalf("fail %d/%d: extra file after recovery: %s", failAt, restoreFailAt, path)
				}
			}
			if err := f.v.CheckNoRotationLeftovers(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
