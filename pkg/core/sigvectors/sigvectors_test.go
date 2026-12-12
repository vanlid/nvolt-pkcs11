package sigvectors

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const dir = "../../../testdata/vectors/signed"

func TestCommittedSignedVectors(t *testing.T) {
	n, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("checked %d files, want 8", n)
	}
}

// tamperPaths lists, per kind, expected values a flipped byte must break.
// (Not pq.seed_b64: tamper flips its middle byte, the first byte of the
// FIPS 203 implicit-rejection value z, which a valid ciphertext never uses.)
var tamperPaths = map[string][]string{
	KindSign:            {"ed25519_public_b64", "mldsa65_public_b64", "fingerprint", "message_b64", "signature.ed25519", "signature.mldsa65"},
	KindEnvKey:          {"master_key_b64", "env_seed_b64", "public.ed25519", "public.mldsa65", "master_key_id"},
	KindVaultID:         {"root.ed25519", "root.mldsa65", "vault_id", "short"},
	KindCanon:           {"accept.0.out", "accept.3.in", "accept.12.out"},
	KindSignedFile:      {"vault_id", "path", "signer", "public.ed25519", "public.mldsa65", "file.sig.ed25519", "file.sig.mldsa65", "file.version", "hash", "file_hash"},
	KindSigningSeedWrap: {"machine_id", "expected_seed_b64", "expected_public.ed25519", "expected_public.mldsa65", "wrapped.classical.ct", "wrapped.pq.ct", "wrapped.nonce", "wrapped.wrapped_seed", "pq.encapsulation_key_b64"},
	KindSignedVault:     {"layout", "pinned_vault_id", "machine.id", "machine.pq.encapsulation_key_b64", "expect.secret.value", "expect.members.1.status"},
}

// tamper changes the value at path (dot-separated; numbers index arrays):
// a base64 value gets one bit of its decoded bytes flipped, a number is
// incremented, any other string gets one character replaced. ok=false if the
// value did not change.
func tamper(t *testing.T, raw []byte, path string) []byte {
	t.Helper()
	var root any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(path, ".")
	var parent any = root
	for _, p := range parts[:len(parts)-1] {
		parent = child(t, parent, p, path)
	}
	last := parts[len(parts)-1]
	old := child(t, parent, last, path)
	var repl any
	switch v := old.(type) {
	case json.Number:
		n, _ := v.Int64()
		repl = json.Number(strconv.FormatInt(n+1, 10))
	case string:
		if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) > 0 && len(v) >= 8 {
			b[len(b)/2] ^= 0x01
			repl = base64.StdEncoding.EncodeToString(b)
		} else {
			r := []byte(v)
			i := len(r) / 2
			if r[i] == 'a' {
				r[i] = 'b'
			} else {
				r[i] = 'a'
			}
			repl = string(r)
		}
	default:
		t.Fatalf("%s: cannot tamper %T", path, old)
	}
	if repl == old {
		t.Fatalf("%s: tamper did not change the value", path)
	}
	switch p := parent.(type) {
	case map[string]any:
		p[last] = repl
	case []any:
		i, _ := strconv.Atoi(last)
		p[i] = repl
	}
	out, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func child(t *testing.T, v any, key, path string) any {
	t.Helper()
	switch c := v.(type) {
	case map[string]any:
		if x, ok := c[key]; ok {
			return x
		}
	case []any:
		if i, err := strconv.Atoi(key); err == nil && i < len(c) {
			return c[i]
		}
	}
	t.Fatalf("%s: no %q", path, key)
	return nil
}

func TestCheckRejectsTampered(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 8 {
		t.Fatalf("files %v %v", files, err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var h Header
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatal(err)
		}
		paths := tamperPaths[h.Kind]
		if len(paths) == 0 {
			t.Fatalf("%s: no tamper paths for kind %q", f, h.Kind)
		}
		seen[h.Kind] = true
		if err := Check(raw); err != nil {
			t.Fatalf("%s: untampered: %v", f, err)
		}
		for _, p := range paths {
			if err := Check(tamper(t, raw, p)); err == nil {
				t.Errorf("%s: tampered %s accepted", filepath.Base(f), p)
			}
		}
	}
	if len(seen) != len(tamperPaths) {
		t.Fatalf("kinds covered %v", seen)
	}
}

func TestCheckRejectsUnsupported(t *testing.T) {
	for _, raw := range []string{
		`{"schema":"pqvolt-signed-vector/2","test_only":true,"name":"x","kind":"sign","description":"TEST ONLY — private keys are public."}`,
		`{"schema":"pqvolt-signed-vector/1","test_only":true,"name":"x","kind":"nope","description":"TEST ONLY — private keys are public."}`,
	} {
		if err := Check([]byte(raw)); err == nil || err.Error() != "sigvectors: x: unsupported" {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "vault-id.json"))
	if err != nil {
		t.Fatal(err)
	}
	notTest := bytes.Replace(raw, []byte(`"test_only": true`), []byte(`"test_only": false`), 1)
	if bytes.Equal(notTest, raw) {
		t.Fatal("test_only not found")
	}
	if err := Check(notTest); err == nil {
		t.Fatal("vector without test_only accepted")
	}
	unknown := bytes.Replace(raw, []byte(`"kind": "vault-id",`), []byte(`"kind": "vault-id", "extra": 1,`), 1)
	if bytes.Equal(unknown, raw) {
		t.Fatal("kind not found")
	}
	if err := Check(unknown); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestSignedVaultVectorNegatives(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(dir, "vault-small.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v SignedVaultVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Negatives) != 4 {
		t.Fatalf("negatives %d", len(v.Negatives))
	}
	if err := checkVaultFiles(&v, v.Files, v.PinnedVaultID); err != nil {
		t.Fatal(err)
	}
	for _, n := range v.Negatives {
		files, pinned, err := applyNegative(&v, n)
		if err != nil {
			t.Fatalf("%s: %v", n.Why, err)
		}
		if err := checkVaultFiles(&v, files, pinned); err == nil {
			t.Fatalf("%s: accepted", n.Why)
		} else {
			t.Logf("%s: %v", n.Why, err)
		}
	}
	// A negative that changes nothing is a broken vector.
	if _, _, err := applyNegative(&v, VaultNegative{Why: "nothing"}); err == nil {
		t.Fatal("empty negative accepted")
	}
	// Dropping a file the check needs fails too.
	delete(v.Files, "members/genesis.json")
	if err := checkVaultFiles(&v, v.Files, v.PinnedVaultID); err == nil {
		t.Fatal("vault without genesis accepted")
	}
}
