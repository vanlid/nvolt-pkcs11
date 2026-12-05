// Package sshtest writes SSH private key files for tests (OpenSSH format,
// optionally passphrase-protected) and checks that a file was left
// untouched. Test-only helper: nothing in the CLI imports it.
package sshtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Kinds of keys NewKey makes.
const (
	RSA2048 = "rsa2048"
	RSA3072 = "rsa3072"
	P256    = "p256"
	P384    = "p384"
	P521    = "p521"
	Ed25519 = "ed25519"
)

// NewKey generates a private key of the given kind.
func NewKey(t testing.TB, kind string) any {
	t.Helper()
	var k any
	var err error
	switch kind {
	case RSA2048:
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	case P256:
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case P384:
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case P521:
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case Ed25519:
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("sshtest: unknown kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Marshal returns key as an OpenSSH private key file ("" pass: unencrypted).
func Marshal(t testing.TB, key any, pass string) []byte {
	t.Helper()
	var blk *pem.Block
	var err error
	if pass == "" {
		blk, err = ssh.MarshalPrivateKey(key, "user@test")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(key, "user@test", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

// Write generates a key of kind, writes it as an OpenSSH file named name in
// dir (mode 0600) and returns the path and the key.
func Write(t testing.TB, dir, name, kind, pass string) (string, any) {
	t.Helper()
	key := NewKey(t, kind)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, Marshal(t, key, pass), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, key
}

// Blob writes an unencrypted openssh-key-v1 file whose public key has the
// given type (x/crypto cannot marshal sk-* or DSA keys) and returns its path.
func Blob(t testing.TB, dir, name, keyType string) string {
	t.Helper()
	str := func(b []byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
		return append(out, b...)
	}
	pub := append(str([]byte(keyType)), str(make([]byte, 32))...)
	priv := binary.BigEndian.AppendUint32(nil, 7)
	priv = binary.BigEndian.AppendUint32(priv, 7)
	priv = append(priv, str([]byte(keyType))...)
	var b []byte
	b = append(b, "openssh-key-v1\x00"...)
	b = append(b, str([]byte("none"))...)
	b = append(b, str([]byte("none"))...)
	b = append(b, str(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, str(pub)...)
	b = append(b, str(priv)...)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// FileState is a file's content hash, mode and mtime.
type FileState struct {
	Sum     [32]byte
	Mode    os.FileMode
	ModTime time.Time
	Size    int64
}

// Snapshot records path's state. It backdates the mtime first, so a rewrite
// within the same clock tick still shows up as a changed mtime.
func Snapshot(t testing.TB, path string) FileState {
	t.Helper()
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	return state(t, path)
}

func state(t testing.TB, path string) FileState {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("source key file gone: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return FileState{Sum: sha256.Sum256(data), Mode: st.Mode(), ModTime: st.ModTime(), Size: st.Size()}
}

// AssertUntouched fails unless path still has the state before recorded:
// same content hash, mode, size and mtime.
func AssertUntouched(t testing.TB, path string, before FileState) {
	t.Helper()
	after := state(t, path)
	if !bytes.Equal(after.Sum[:], before.Sum[:]) || after.Mode != before.Mode || !after.ModTime.Equal(before.ModTime) || after.Size != before.Size {
		t.Fatalf("source key file %s changed: before %+v after %+v", path, before, after)
	}
}
