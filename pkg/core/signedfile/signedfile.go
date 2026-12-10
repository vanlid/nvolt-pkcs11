// Package signedfile embeds hybrid signatures (package sign) in signed vault
// files. A signature covers the message
//
//	"pqvolt/signed-file/v1" || 0x00 || role || 0x00 || lp16(vault ID) ||
//	lp16(logical path) || lp32(canonical content)
//
// where the content is the canonical JSON (package canon) of the file without
// its signature members. Each role has its own JSON member, so one file can
// carry several signatures (a member's and the environment key's).
//
// Pure Go, no I/O. The message format is frozen at the 1.0.25.4 release and
// pinned by the TEST-ONLY vectors in testdata/vectors/signed.
package signedfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/iluxav/nvolt/pkg/core/canon"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// Roles of a signature. Each role has its own JSON member (see SigMembers).
const (
	RoleMember  = "member"   // a member machine, member "sig", signer = machine ID
	RoleEnv     = "env"      // the environment key, member "env_sig", no signer
	RolePrevEnv = "prev-env" // the previous environment key (rotation handover), "prev_env_sig"
	RoleRoot    = "root"     // the vault's throwaway root key (genesis), "root_sig"
	RoleRecord  = "record"   // membership record signers, array "sigs", signer = machine ID
)

const (
	messageLabel  = "pqvolt/signed-file/v1"
	maxPathLength = 1024
)

var roleMembers = map[string]string{
	RoleMember:  "sig",
	RoleEnv:     "env_sig",
	RolePrevEnv: "prev_env_sig",
	RoleRoot:    "root_sig",
	RoleRecord:  "sigs",
}

// SigMembers are the top-level members that hold signatures. They are never
// part of the signed content.
var SigMembers = []string{"sig", "env_sig", "prev_env_sig", "root_sig", "sigs"}

// writeOrder puts the signature members at the end of a written file.
var writeOrder = []string{"sigs", "sig", "env_sig", "prev_env_sig", "root_sig"}

// Sig is one embedded signature; both halves are standard base64.
type Sig struct {
	Signer  string `json:"signer,omitempty"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

var b64 = base64.StdEncoding.Strict()

// CheckPath checks a logical path (relative to the vault's content root):
// non-empty, "/"-separated, no leading "/", no "\", no empty, "." or ".."
// segment, valid UTF-8 without control characters, at most 1024 bytes.
func CheckPath(p string) error {
	bad := fmt.Errorf("signedfile: invalid logical path %q", p)
	if p == "" || len(p) > maxPathLength || !utf8.ValidString(p) || strings.ContainsRune(p, '\\') {
		return bad
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return bad
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return bad
		}
	}
	return nil
}

func memberOf(role string) (string, error) {
	m, ok := roleMembers[role]
	if !ok {
		return "", fmt.Errorf("signedfile: unknown role %q", role)
	}
	return m, nil
}

func appendLP(dst, b []byte, size int) ([]byte, error) {
	n := len(b)
	switch size {
	case 2:
		if n > 0xffff {
			return nil, errors.New("signedfile: field too long")
		}
		dst = append(dst, byte(n>>8), byte(n))
	case 4:
		if uint64(n) > 0xffffffff {
			return nil, errors.New("signedfile: field too long")
		}
		dst = append(dst, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(dst, b...), nil
}

// Message is the byte string a signature of role covers:
// "pqvolt/signed-file/v1" || 0x00 || role || 0x00 || lp16(vaultID) ||
// lp16(path) || lp32(content). The role, vault ID and path are checked.
func Message(role, vaultID, path string, content []byte) ([]byte, error) {
	if _, err := memberOf(role); err != nil {
		return nil, err
	}
	if err := sign.CheckVaultID(vaultID); err != nil {
		return nil, fmt.Errorf("signedfile: %w", err)
	}
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(messageLabel)+len(role)+len(vaultID)+len(path)+len(content)+10)
	msg = append(msg, messageLabel...)
	msg = append(msg, 0)
	msg = append(msg, role...)
	msg = append(msg, 0)
	msg, _ = appendLP(msg, []byte(vaultID), 2)
	msg, _ = appendLP(msg, []byte(path), 2)
	return appendLP(msg, content, 4)
}

// Content is the signed content of a file: its canonical JSON without the
// signature members.
func Content(file []byte) ([]byte, error) {
	return canon.Without(file, SigMembers...)
}

func encodeSig(signer string, s sign.Signature) Sig {
	return Sig{Signer: signer, Ed25519: b64.EncodeToString(s.Ed25519), MLDSA65: b64.EncodeToString(s.MLDSA65)}
}

func (s Sig) decode() (sign.Signature, bool) {
	ed, err1 := b64.DecodeString(s.Ed25519)
	ml, err2 := b64.DecodeString(s.MLDSA65)
	if err1 != nil || err2 != nil || len(ed) == 0 || len(ml) == 0 {
		return sign.Signature{}, false
	}
	return sign.Signature{Ed25519: ed, MLDSA65: ml}, true
}

// members splits a file into its top-level members. Content(file) must have
// succeeded first (it rejects duplicate keys, which Unmarshal would merge).
func members(file []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(file, &m); err != nil || m == nil {
		return nil, errors.New("signedfile: not a JSON object")
	}
	return m, nil
}

func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Sign signs file as role for vaultID and path and returns the file with the
// signature set, written with canon.Indent (signature members last). RoleMember
// and RoleRecord need a signer (the machine ID); the key roles take none.
// RoleRecord appends to "sigs" and refuses a second signature by one signer;
// the other roles replace their member.
func Sign(file []byte, role, vaultID, path, signer string, k *sign.PrivateKey) ([]byte, error) {
	member, err := memberOf(role)
	if err != nil {
		return nil, err
	}
	needsSigner := role == RoleMember || role == RoleRecord
	if needsSigner && signer == "" {
		return nil, fmt.Errorf("signedfile: a %s signature needs a signer", role)
	}
	if !needsSigner && signer != "" {
		return nil, fmt.Errorf("signedfile: a %s signature has no signer", role)
	}
	content, err := Content(file)
	if err != nil {
		return nil, err
	}
	m, err := members(file)
	if err != nil {
		return nil, err
	}
	var sigs []Sig
	if role == RoleRecord {
		if _, ok := m[member]; ok {
			if sigs, err = RecordSigs(file); err != nil {
				return nil, err
			}
		}
		if slices.ContainsFunc(sigs, func(s Sig) bool { return s.Signer == signer }) {
			return nil, fmt.Errorf("signedfile: %s already signed this record", signer)
		}
	}
	msg, err := Message(role, vaultID, path, content)
	if err != nil {
		return nil, err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return nil, err
	}
	var raw []byte
	if role == RoleRecord {
		raw, err = json.Marshal(append(sigs, encodeSig(signer, sig)))
	} else {
		raw, err = json.Marshal(encodeSig(signer, sig))
	}
	if err != nil {
		return nil, err
	}
	m[member] = raw
	out, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return canon.Indent(out, writeOrder...)
}

// Verify checks the signature of a single-signature role (all but
// RoleRecord) against pub and returns its signer ("" for key roles).
func Verify(file []byte, role, vaultID, path string, pub sign.PublicKey) (signer string, err error) {
	member, err := memberOf(role)
	if err != nil {
		return "", err
	}
	if role == RoleRecord {
		return "", errors.New("signedfile: record signatures are checked with RecordSigs and VerifyRecordSig")
	}
	content, err := Content(file)
	if err != nil {
		return "", err
	}
	m, err := members(file)
	if err != nil {
		return "", err
	}
	raw, ok := m[member]
	if !ok {
		return "", fmt.Errorf("signedfile: not signed (%s missing)", member)
	}
	malformed := fmt.Errorf("signedfile: malformed %s", member)
	var s Sig
	if decodeStrict(raw, &s) != nil || (role == RoleMember) != (s.Signer != "") {
		return "", malformed
	}
	sig, ok := s.decode()
	if !ok {
		return "", malformed
	}
	msg, err := Message(role, vaultID, path, content)
	if err != nil {
		return "", err
	}
	if err := sign.Verify(pub, msg, sig); err != nil {
		return "", fmt.Errorf("signedfile: %s: %w", member, err)
	}
	return s.Signer, nil
}

// RecordSigs returns the signatures of a membership record ("sigs"): each
// has a signer, and no signer appears twice.
func RecordSigs(file []byte) ([]Sig, error) {
	if _, err := Content(file); err != nil {
		return nil, err
	}
	m, err := members(file)
	if err != nil {
		return nil, err
	}
	raw, ok := m["sigs"]
	if !ok {
		return nil, errors.New("signedfile: not signed (sigs missing)")
	}
	malformed := errors.New("signedfile: malformed sigs")
	var sigs []Sig
	if decodeStrict(raw, &sigs) != nil || len(sigs) == 0 {
		return nil, malformed
	}
	seen := map[string]bool{}
	for _, s := range sigs {
		if _, ok := s.decode(); !ok || s.Signer == "" || seen[s.Signer] {
			return nil, malformed
		}
		seen[s.Signer] = true
	}
	return sigs, nil
}

// VerifyRecordSig checks one record signature (from RecordSigs) against the
// signer's public key.
func VerifyRecordSig(file []byte, s Sig, vaultID, path string, pub sign.PublicKey) error {
	content, err := Content(file)
	if err != nil {
		return err
	}
	sig, ok := s.decode()
	if !ok || s.Signer == "" {
		return errors.New("signedfile: malformed sigs")
	}
	msg, err := Message(RoleRecord, vaultID, path, content)
	if err != nil {
		return err
	}
	if err := sign.Verify(pub, msg, sig); err != nil {
		return fmt.Errorf("signedfile: sigs: %w", err)
	}
	return nil
}

// Hash is the record hash: "sha256:" + hex(SHA-256(Content(file))). It
// excludes the signatures, so adding a signature does not change it.
func Hash(file []byte) (string, error) {
	c, err := Content(file)
	if err != nil {
		return "", err
	}
	return sha256Hex(c), nil
}

// FileHash is "sha256:" + hex(SHA-256(canon.Canonical(file))): the whole file
// including its signatures.
func FileHash(file []byte) (string, error) {
	c, err := canon.Canonical(file)
	if err != nil {
		return "", err
	}
	return sha256Hex(c), nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
