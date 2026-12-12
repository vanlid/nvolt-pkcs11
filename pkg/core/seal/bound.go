package seal

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

// Bound blobs (rc2 item 20G): a sealed seed that may be published in the
// vault (machines/<id>.json pq.sealed_seed) and is cached locally. Layout:
//
//	"NVPQ2" | uint16 len(name) | name | uint16 len(binding) | binding | payload
//
// binding = "nvolt/seal/bind/v1" | uint16 len(machineID) | machineID |
// uint16 len(pqFingerprint) | pqFingerprint
//
// Everything before the payload (the "header") is passed to the sealer as
// additional authenticated data (BoundSealer), so a blob moved to another
// machine's file, relabelled with another fingerprint, or modified fails to
// unseal. The binding is also checked in clear first, for a readable error,
// and the unsealed seed must derive the expected pq public key fingerprint.
// "NVPQ1" blobs (unbound, written before item 20G) stay readable.

// MagicBound starts every bound blob.
const MagicBound = "NVPQ2"

const bindingLabel = "nvolt/seal/bind/v1"

// Binding is what a bound blob is tied to.
type Binding struct {
	MachineID     string
	PQFingerprint string // "SHA256:" + base64(sha256(ML-KEM-768 encapsulation key))
}

// BoundSealer is a Sealer that can authenticate extra data (the bound-blob
// header) in its payload. software, tpm and fido2 implement it; keychain and
// strongbox do not (their seeds are not published).
type BoundSealer interface {
	Sealer
	SealBound(seed, aad []byte) ([]byte, error)
	UnsealBound(payload, aad []byte) ([]byte, error)
}

// ErrNotBindable is returned when a sealer cannot produce a bound blob.
var ErrNotBindable = errors.New("seal: this sealer cannot publish its sealed seed")

func appendLen16(b []byte, s string) ([]byte, error) {
	if len(s) > 0xffff {
		return nil, errors.New("seal: field too long")
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...), nil
}

func (b Binding) encode() ([]byte, error) {
	if b.MachineID == "" || b.PQFingerprint == "" {
		return nil, errors.New("seal: binding needs a machine ID and a pq fingerprint")
	}
	out := []byte(bindingLabel)
	out, err := appendLen16(out, b.MachineID)
	if err != nil {
		return nil, err
	}
	return appendLen16(out, b.PQFingerprint)
}

func boundHeader(name string, b Binding) ([]byte, error) {
	if name == "" || len(name) > 0xffff {
		return nil, fmt.Errorf("seal: sealer name length %d out of range", len(name))
	}
	bb, err := b.encode()
	if err != nil {
		return nil, err
	}
	h := []byte(MagicBound)
	h, _ = appendLen16(h, name)
	h = binary.BigEndian.AppendUint16(h, uint16(len(bb)))
	return append(h, bb...), nil
}

// PQFingerprint returns the pq public key fingerprint of a 64-byte seed.
func PQFingerprint(seed []byte) (string, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return "", fmt.Errorf("seal: bad seed: %w", err)
	}
	h := sha256.Sum256(dk.EncapsulationKey().Bytes())
	return "SHA256:" + base64.StdEncoding.EncodeToString(h[:]), nil
}

// IsBound reports whether blob is a bound ("NVPQ2") blob.
func IsBound(blob []byte) bool { return bytes.HasPrefix(blob, []byte(MagicBound)) }

// SealSeedBound seals seed with s into a bound blob tied to b. The seed must
// derive b.PQFingerprint.
func SealSeedBound(s Sealer, seed []byte, b Binding) ([]byte, error) {
	if s == nil {
		return nil, errors.New("seal: no sealer")
	}
	bs, ok := s.(BoundSealer)
	if !ok {
		return nil, fmt.Errorf("%w (sealer %q)", ErrNotBindable, s.Name())
	}
	fp, err := PQFingerprint(seed)
	if err != nil {
		return nil, err
	}
	if fp != b.PQFingerprint {
		return nil, fmt.Errorf("seal: seed has pq fingerprint %s, binding says %s", fp, b.PQFingerprint)
	}
	h, err := boundHeader(s.Name(), b)
	if err != nil {
		return nil, err
	}
	payload, err := bs.SealBound(seed, h)
	if err != nil {
		return nil, err
	}
	return append(h, payload...), nil
}

// DecodeBoundBlob splits a bound blob into sealer name, binding, header
// (the AAD) and payload.
func DecodeBoundBlob(blob []byte) (name string, b Binding, header, payload []byte, err error) {
	bad := func(what string) (string, Binding, []byte, []byte, error) {
		return "", Binding{}, nil, nil, fmt.Errorf("seal: malformed bound blob (%s)", what)
	}
	if !IsBound(blob) {
		return bad("bad magic")
	}
	r := blob[len(MagicBound):]
	read := func() ([]byte, bool) {
		if len(r) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(r))
		if n > len(r)-2 {
			return nil, false
		}
		v := r[2 : 2+n]
		r = r[2+n:]
		return v, true
	}
	nm, ok := read()
	if !ok || len(nm) == 0 {
		return bad("sealer name")
	}
	bb, ok := read()
	if !ok || !bytes.HasPrefix(bb, []byte(bindingLabel)) {
		return bad("binding")
	}
	r2 := r
	r = bb[len(bindingLabel):]
	id, ok1 := read()
	fp, ok2 := read()
	if !ok1 || !ok2 || len(r) != 0 || len(id) == 0 || len(fp) == 0 {
		return bad("binding fields")
	}
	if len(r2) == 0 {
		return bad("empty payload")
	}
	hlen := len(blob) - len(r2)
	return string(nm), Binding{MachineID: string(id), PQFingerprint: string(fp)}, blob[:hlen], r2, nil
}

// UnsealSeedBound unseals a bound blob with s, refusing one bound to another
// machine or pq key, and checks the seed derives want.PQFingerprint.
func UnsealSeedBound(s Sealer, blob []byte, want Binding) ([]byte, error) {
	if s == nil {
		return nil, errors.New("seal: no sealer")
	}
	name, got, header, payload, err := DecodeBoundBlob(blob)
	if err != nil {
		return nil, err
	}
	if name != s.Name() {
		return nil, fmt.Errorf("seal: blob sealed by %q, not %q", name, s.Name())
	}
	if got.MachineID != want.MachineID {
		return nil, fmt.Errorf("seal: sealed seed belongs to machine %q, not %q", got.MachineID, want.MachineID)
	}
	if got.PQFingerprint != want.PQFingerprint {
		return nil, fmt.Errorf("seal: sealed seed is for pq key %s, but machine %s has pq key %s", got.PQFingerprint, want.MachineID, want.PQFingerprint)
	}
	bs, ok := s.(BoundSealer)
	if !ok {
		return nil, fmt.Errorf("%w (sealer %q)", ErrNotBindable, s.Name())
	}
	seed, err := bs.UnsealBound(payload, header)
	if err != nil {
		return nil, err
	}
	fp, err := PQFingerprint(seed)
	if err != nil || fp != want.PQFingerprint {
		clear(seed)
		return nil, fmt.Errorf("seal: unsealed seed does not match pq key %s", want.PQFingerprint)
	}
	return seed, nil
}

// UnsealSeedAny unseals an unbound ("NVPQ1") or bound ("NVPQ2") blob. A bound
// blob needs want; for an unbound blob want (if given) is checked against
// the seed's fingerprint after unsealing.
func UnsealSeedAny(s Sealer, blob []byte, want *Binding) ([]byte, error) {
	if IsBound(blob) {
		if want == nil {
			return nil, errors.New("seal: a bound sealed seed needs the machine ID and pq fingerprint to unseal")
		}
		return UnsealSeedBound(s, blob, *want)
	}
	seed, err := UnsealSeed(s, blob)
	if err != nil {
		return nil, err
	}
	if want != nil && want.PQFingerprint != "" {
		if fp, err := PQFingerprint(seed); err != nil || fp != want.PQFingerprint {
			clear(seed)
			return nil, fmt.Errorf("seal: unsealed seed does not match pq key %s", want.PQFingerprint)
		}
	}
	return seed, nil
}

// BlobSealerName returns the sealer name of an unbound or bound blob.
func BlobSealerName(blob []byte) (string, error) {
	if IsBound(blob) {
		name, _, _, _, err := DecodeBoundBlob(blob)
		return name, err
	}
	name, _, err := DecodeBlob(blob)
	return name, err
}
