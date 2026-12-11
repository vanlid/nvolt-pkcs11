package signedfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/canon"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

const testPath = "secrets/prod/K.enc.json"

func key(t *testing.T, b byte) *sign.PrivateKey {
	t.Helper()
	k, err := sign.NewKeyFromSeed(bytes.Repeat([]byte{b}, sign.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func vaultID(t *testing.T, b byte) string {
	t.Helper()
	return sign.VaultID(key(t, b).Public())
}

func mustSign(t *testing.T, file []byte, role, vid, path, signer string, k *sign.PrivateKey) []byte {
	t.Helper()
	out, err := Sign(file, role, vid, path, signer, k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignVerifyMember(t *testing.T) {
	k, vid := key(t, 1), vaultID(t, 9)
	f := mustSign(t, []byte(`{"a":1}`), RoleMember, vid, testPath, "m1", k)
	if !bytes.HasSuffix(f, []byte("}\n")) || !strings.Contains(string(f), `"sig": {`) {
		t.Fatalf("file %s", f)
	}
	signer, err := Verify(f, RoleMember, vid, testPath, k.Public())
	if err != nil {
		t.Fatal(err)
	}
	if signer != "m1" {
		t.Fatalf("signer %q", signer)
	}
	if _, err := Verify(f, RoleMember, vid, testPath, key(t, 2).Public()); !errors.Is(err, sign.ErrBadSignature) {
		t.Fatalf("other key: %v", err)
	}
}

func TestMessageBindsEverything(t *testing.T) {
	k, vid := key(t, 1), vaultID(t, 9)
	f := mustSign(t, []byte(`{"a":1}`), RoleMember, vid, testPath, "m1", k)
	pub := k.Public()
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, sign.ErrBadSignature) {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.HasPrefix(err.Error(), "signedfile: sig: sign: ") {
			t.Fatalf("%s: text %q", name, err)
		}
	}
	_, err := Verify(f, RoleMember, vaultID(t, 8), testPath, pub)
	check("vault ID", err)
	_, err = Verify(f, RoleMember, vid, "secrets/prod/L.enc.json", pub)
	check("path", err)
	_, err = Verify(f, RoleMember, vid, "secrets/staging/K.enc.json", pub)
	check("environment in path", err)

	// Role: the same signature bytes under env_sig do not verify as env.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(f, &m); err != nil {
		t.Fatal(err)
	}
	var s Sig
	if err := json.Unmarshal(m["sig"], &s); err != nil {
		t.Fatal(err)
	}
	s.Signer = ""
	m["env_sig"], _ = json.Marshal(s)
	delete(m, "sig")
	asEnv, _ := json.Marshal(m)
	_, err = Verify(asEnv, RoleEnv, vid, testPath, pub)
	if !errors.Is(err, sign.ErrBadSignature) {
		t.Fatalf("role: %v", err)
	}

	// Content.
	changed := bytes.Replace(f, []byte(`"a": 1`), []byte(`"a": 2`), 1)
	if bytes.Equal(changed, f) {
		t.Fatal("content not changed")
	}
	_, err = Verify(changed, RoleMember, vid, testPath, pub)
	check("content", err)
	added := bytes.Replace(f, []byte(`"a": 1`), []byte(`"a": 1, "b": 2`), 1)
	_, err = Verify(added, RoleMember, vid, testPath, pub)
	check("added member", err)

	// A sig block moved to another file with identical content at another path.
	other := mustSign(t, []byte(`{"a":1}`), RoleMember, vid, "secrets/prod/L.enc.json", "m1", k)
	if _, err := Verify(other, RoleMember, vid, "secrets/prod/L.enc.json", pub); err != nil {
		t.Fatal(err)
	}
	var mo map[string]json.RawMessage
	json.Unmarshal(other, &mo)
	mo["sig"] = m0sig(t, f)
	moved, _ := json.Marshal(mo)
	_, err = Verify(moved, RoleMember, vid, "secrets/prod/L.enc.json", pub)
	check("moved sig", err)
}

func m0sig(t *testing.T, f []byte) json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(f, &m); err != nil {
		t.Fatal(err)
	}
	return m["sig"]
}

func TestFormattingDoesNotMatter(t *testing.T) {
	k, vid := key(t, 1), vaultID(t, 9)
	f := mustSign(t, []byte(`{"z":"é<>","a":[1,{"y":null}]}`), RoleMember, vid, testPath, "m1", k)
	compact, err := canon.Canonical(f) // "sig" sorted between "a" and "z"
	if err != nil {
		t.Fatal(err)
	}
	var v any
	json.Unmarshal(f, &v)
	tabbed, _ := json.MarshalIndent(v, "", "\t") // HTML-escaped <, >
	for name, g := range map[string][]byte{"compact": compact, "tabbed": tabbed} {
		if bytes.Equal(g, f) {
			t.Fatalf("%s: unchanged", name)
		}
		if _, err := Verify(g, RoleMember, vid, testPath, k.Public()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestTwoRolesIndependent(t *testing.T) {
	m, env, vid := key(t, 1), key(t, 2), vaultID(t, 9)
	f := mustSign(t, []byte(`{"a":1}`), RoleMember, vid, testPath, "m1", m)
	f = mustSign(t, f, RoleEnv, vid, testPath, "", env)
	if _, err := Verify(f, RoleMember, vid, testPath, m.Public()); err != nil {
		t.Fatal(err)
	}
	if signer, err := Verify(f, RoleEnv, vid, testPath, env.Public()); err != nil || signer != "" {
		t.Fatalf("env: %q %v", signer, err)
	}
	c, err := Content(f)
	if err != nil || string(c) != `{"a":1}` {
		t.Fatalf("content %s %v", c, err)
	}
	if i, j := bytes.Index(f, []byte(`"sig"`)), bytes.Index(f, []byte(`"env_sig"`)); i < 0 || j < i {
		t.Fatalf("member order in %s", f)
	}
	var mm map[string]json.RawMessage
	json.Unmarshal(f, &mm)
	delete(mm, "env_sig")
	noEnv, _ := json.Marshal(mm)
	if _, err := Verify(noEnv, RoleMember, vid, testPath, m.Public()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(noEnv, RoleEnv, vid, testPath, env.Public()); err == nil || err.Error() != "signedfile: not signed (env_sig missing)" {
		t.Fatalf("env missing: %v", err)
	}
	if _, err := Sign(f, RoleEnv, vid, testPath, "m1", env); err == nil {
		t.Fatal("env signature with a signer accepted")
	}
	if _, err := Sign(f, RoleMember, vid, testPath, "", m); err == nil {
		t.Fatal("member signature without a signer accepted")
	}
	if _, err := Sign(f, "admin", vid, testPath, "m1", m); err == nil {
		t.Fatal("unknown role accepted")
	}
}

func TestRecordSigsAppend(t *testing.T) {
	a, b, vid := key(t, 1), key(t, 2), vaultID(t, 9)
	const p = "members/vouch-x.json"
	f := mustSign(t, []byte(`{"kind":"vouch"}`), RoleRecord, vid, p, "m1", a)
	f = mustSign(t, f, RoleRecord, vid, p, "m2", b)
	sigs, err := RecordSigs(f)
	if err != nil || len(sigs) != 2 || sigs[0].Signer != "m1" || sigs[1].Signer != "m2" {
		t.Fatalf("sigs %+v %v", sigs, err)
	}
	keys := map[string]*sign.PrivateKey{"m1": a, "m2": b}
	for _, s := range sigs {
		if err := VerifyRecordSig(f, s, vid, p, keys[s.Signer].Public()); err != nil {
			t.Fatalf("%s: %v", s.Signer, err)
		}
	}
	if err := VerifyRecordSig(f, sigs[0], vid, p, b.Public()); !errors.Is(err, sign.ErrBadSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := VerifyRecordSig(f, sigs[0], vid, "members/other.json", a.Public()); !errors.Is(err, sign.ErrBadSignature) {
		t.Fatalf("wrong path: %v", err)
	}
	if _, err := Sign(f, RoleRecord, vid, p, "m1", a); err == nil || err.Error() != "signedfile: m1 already signed this record" {
		t.Fatalf("same signer twice: %v", err)
	}
	if _, err := Verify(f, RoleRecord, vid, p, a.Public()); err == nil {
		t.Fatal("Verify accepted the record role")
	}
	if _, err := RecordSigs([]byte(`{"a":1}`)); err == nil || err.Error() != "signedfile: not signed (sigs missing)" {
		t.Fatalf("no sigs: %v", err)
	}
	if _, err := RecordSigs([]byte(`{"sigs":{}}`)); err == nil || err.Error() != "signedfile: malformed sigs" {
		t.Fatalf("bad sigs: %v", err)
	}
}

func TestHashExcludesSigs(t *testing.T) {
	a, b, vid := key(t, 1), key(t, 2), vaultID(t, 9)
	const p = "members/removal-x.json"
	one := mustSign(t, []byte(`{"kind":"removal"}`), RoleRecord, vid, p, "m1", a)
	two := mustSign(t, one, RoleRecord, vid, p, "m2", b)
	h1, err := Hash(one)
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := Hash(two)
	if h1 != h2 || !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("hash %s / %s", h1, h2)
	}
	f1, _ := FileHash(one)
	f2, _ := FileHash(two)
	if f1 == f2 || f1 == h1 || !strings.HasPrefix(f1, "sha256:") {
		t.Fatalf("file hash %s / %s", f1, f2)
	}
	// Formatting does not change either hash.
	compact, _ := canon.Canonical(two)
	if h, _ := Hash(compact); h != h2 {
		t.Fatal("hash depends on formatting")
	}
	if h, _ := FileHash(compact); h != f2 {
		t.Fatal("file hash depends on formatting")
	}
}

func TestCheckPath(t *testing.T) {
	for _, ok := range []string{"machines/m-1.json", "app/secrets/prod/K.enc.json", "policy.json", "a/.b/c..d"} {
		if err := CheckPath(ok); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/x", "a//b", "a/../b", `a\b`, "./a", "a/.", "a/", "..", "a\x00b", "a\nb", "a\x7fb", "\xff", strings.Repeat("a", 1025)} {
		err := CheckPath(bad)
		if err == nil || err.Error() != fmt.Sprintf("signedfile: invalid logical path %q", bad) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if err := CheckPath(strings.Repeat("a", 1024)); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign([]byte(`{}`), RoleMember, vaultID(t, 9), "/x", "m1", key(t, 1)); err == nil {
		t.Fatal("Sign accepted a bad path")
	}
}

func TestNotSigned(t *testing.T) {
	vid := vaultID(t, 9)
	_, err := Verify([]byte(`{"a":1}`), RoleMember, vid, testPath, key(t, 1).Public())
	if err == nil || err.Error() != "signedfile: not signed (sig missing)" {
		t.Fatalf("err %v", err)
	}
	for _, bad := range []string{`{"sig":1}`, `{"sig":{"signer":"m1","ed25519":"!","mldsa65":"AA=="}}`, `{"sig":{"ed25519":"AA==","mldsa65":"AA=="}}`, `{"sig":{"signer":"m1","ed25519":"AA==","mldsa65":"AA==","x":1}}`} {
		_, err := Verify([]byte(bad), RoleMember, vid, testPath, key(t, 1).Public())
		if err == nil || err.Error() != "signedfile: malformed sig" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	if _, err := Verify([]byte(`{"a":1.5,"sig":{}}`), RoleMember, vid, testPath, key(t, 1).Public()); err == nil {
		t.Fatal("non-canonical content accepted")
	}
}

func TestMessageLayout(t *testing.T) {
	vid := vaultID(t, 9)
	msg, err := Message(RoleEnv, vid, "a/b", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("pqvolt/signed-file/v1\x00env\x00")
	want = append(want, 0, byte(len(vid)))
	want = append(want, vid...)
	want = append(want, 0, 3, 'a', '/', 'b', 0, 0, 0, 2, '{', '}')
	if !bytes.Equal(msg, want) {
		t.Fatalf("message %q", msg)
	}
	if _, err := Message(RoleEnv, "pqv1-x", "a/b", nil); err == nil {
		t.Fatal("bad vault ID accepted")
	}
	if _, err := Message("x", vid, "a/b", nil); err == nil {
		t.Fatal("bad role accepted")
	}
}
