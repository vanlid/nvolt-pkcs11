package vaultops

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

func TestSecretV3RoundTrip(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			s := f.open()
			got, err := s.RevealSecret("prod", "API_KEY", f.mk)
			if err != nil || got != "s3cret" {
				t.Fatal(got, err)
			}
			w, err := s.PutSecret("prod", "DB_URL", "postgres://x", f.mk, f.b.signer())
			if err != nil {
				t.Fatal(err)
			}
			if w.Path != s.secretPath("prod", "DB_URL") || strings.Contains(string(w.Data), "postgres") {
				t.Fatal("write")
			}
			f.write(f.lp("secrets/prod/DB_URL.enc.json"), w.Data)
			if got, err := f.open().RevealSecret("prod", "DB_URL", f.mk); err != nil || got != "postgres://x" {
				t.Fatal(got, err)
			}
			// Wrong master key for the environment: refused before writing.
			if _, err := s.PutSecret("prod", "X", "v", masterKey(t), f.a.signer()); err == nil {
				t.Fatal("put with another key")
			}
		})
	}
}

func TestSecretAADBinds(t *testing.T) {
	mk := masterKey(t)
	data, err := SealSecretV3(mk, "app", "prod", "A", "v")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := OpenSecretV3(data, mk, "app", "prod", "A"); err != nil || v != "v" {
		t.Fatal(v, err)
	}
	for _, c := range [][3]string{{"other", "prod", "A"}, {"app", "staging", "A"}, {"app", "prod", "B"}, {"", "prod", "A"}} {
		if _, err := OpenSecretV3(data, mk, c[0], c[1], c[2]); err == nil {
			t.Fatalf("opened as %v", c)
		}
	}
	// A member with access re-signs a moved ciphertext: still refused.
	f := newSignedFixture(t, "org")
	s := f.open()
	src := f.read(f.lp("secrets/prod/API_KEY.enc.json"))
	content, _ := signedfile.Content(src)
	lp := f.lp("secrets/prod/OTHER.enc.json")
	ek, _ := sign.EnvKeyFromMaster(f.mk)
	moved, err := s.signFile(content, lp, f.b.signer(), ek)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, moved)
	_, err = f.open().RevealSecret("prod", "OTHER", f.mk)
	if err == nil || err.Error() != "signed vault: "+lp+": does not decrypt for this project, environment and key" {
		t.Fatalf("got %v", err)
	}
}

func TestSecretSwapBetweenKeysRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	f.write(f.lp("secrets/prod/B.enc.json"), f.read(f.lp("secrets/prod/API_KEY.enc.json")))
	_, err := f.open().RevealSecret("prod", "B", f.mk)
	if !errors.Is(err, ErrUnverified) || err.Error() != "signed vault: app/secrets/prod/B.enc.json: signature does not verify (ed25519)" {
		t.Fatalf("got %v", err)
	}
}

func TestRevealStaleKey(t *testing.T) {
	f := newSignedFixture(t, "project")
	s := f.open()
	k2 := masterKey(t)
	rotateKeyInfo(t, f, s, k2)
	// The secret is still sealed and env-signed under k1 (a merge of a branch
	// that added it while another branch rotated).
	_, err := f.open().RevealSecret("prod", "API_KEY", k2)
	id1, _ := sign.MasterKeyID(f.mk)
	id2, _ := sign.MasterKeyID(k2)
	want := "signed vault: secret API_KEY in prod is encrypted with an older key (" + id1[:8] + ", current " + id2[:8] + "): run 'pqvolt vault verify --fix' on a machine that held the old key"
	if !errors.Is(err, ErrStaleKey) || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// OpenSecretV3 refuses before decrypting too.
	if _, err := OpenSecretV3(f.read("secrets/prod/API_KEY.enc.json"), k2, "", "prod", "API_KEY"); !errors.Is(err, ErrStaleKey) {
		t.Fatalf("got %v", err)
	}
}

func TestSecretNeedsEnvSig(t *testing.T) {
	f := newSignedFixture(t, "org")
	lp := f.lp("secrets/prod/API_KEY.enc.json")
	f.editJSON(lp, func(m map[string]any) { delete(m, "env_sig") })
	_, err := f.open().RevealSecret("prod", "API_KEY", f.mk)
	if err == nil || err.Error() != "signed vault: "+lp+": environment signature missing or wrong for app/prod" {
		t.Fatalf("got %v", err)
	}
	// Member signature only, made by a member without access (no env key).
	raw, _ := SealSecretV3(masterKey(t), "app", "prod", "API_KEY", "evil")
	data, _ := f.open().signFile(raw, lp, f.b.signer(), nil)
	f.write(lp, data)
	if _, err := f.open().RevealSecret("prod", "API_KEY", f.mk); !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
}

// A7: the ciphertext is under HKDF(mk, "pqvolt/secret-key/v1"), not under mk.
func TestSecretV3UsesDerivedKey(t *testing.T) {
	mk := bytes.Repeat([]byte{0x07}, 32)
	raw, err := SealSecretV3(mk, "", "prod", "K", "value")
	if err != nil {
		t.Fatal(err)
	}
	var sec model.SecretV3
	if err := json.Unmarshal(raw, &sec); err != nil {
		t.Fatal(err)
	}
	ct, _ := base64.StdEncoding.DecodeString(sec.Data)
	nonce, _ := base64.StdEncoding.DecodeString(sec.Nonce)
	aad := secretAAD("", "prod", "K", sec.KeyID)
	open := func(key []byte) error {
		g, err := newGCM(key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = g.Open(nil, nonce, ct, aad)
		return err
	}
	if open(mk) == nil {
		t.Fatal("secret opens with the raw master key")
	}
	sk, err := sign.SecretKeyFromMaster(mk)
	if err != nil {
		t.Fatal(err)
	}
	if err := open(sk); err != nil {
		t.Fatalf("secret does not open with the derived key: %v", err)
	}
}
