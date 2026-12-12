package vaultops

import (
	"crypto/mlkem"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// MachineCode returns the machine code (hybrid.MachineCode) of a machine
// record: over its classical public key (public_key, a PUBLIC KEY PEM that
// must parse as PKIX) and, when the record has a pq block, its ML-KEM-768
// encapsulation key (pq.public_key). The stored fingerprint strings are not
// used. A record whose keys do not decode gives an error (no code), never a
// code over something a wrap would not use.
func MachineCode(m *types.MachineInfo) (string, error) {
	der, ek, err := codeKeys(m)
	if err != nil {
		return "", err
	}
	if ek == nil {
		return hybrid.MachineCode(der, "", nil)
	}
	return hybrid.MachineCode(der, model.AlgMLKEM, ek)
}

func codeKeys(m *types.MachineInfo) (der, ek []byte, err error) {
	if m == nil {
		return nil, nil, errors.New("machine code: no machine")
	}
	der, err = spkiFromPEM(m.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("machine code for %s: %w", m.ID, err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return nil, nil, fmt.Errorf("machine code for %s: public key does not parse", m.ID)
	}
	if m.PQ == nil {
		return der, nil, nil
	}
	if m.PQ.Alg != model.AlgMLKEM {
		return nil, nil, fmt.Errorf("machine code for %s: unsupported pq.alg %q", m.ID, m.PQ.Alg)
	}
	ek, err = base64.StdEncoding.DecodeString(m.PQ.PublicKey)
	if err != nil || len(ek) != mlkem.EncapsulationKeySize768 {
		return nil, nil, fmt.Errorf("machine code for %s: pq public key is not an ML-KEM-768 key", m.ID)
	}
	return der, ek, nil
}

// MachineCodeV2 returns the v2 machine code of a machine record in a signed
// vault (hybrid.MachineCodeV2): its classical key, its ML-KEM key and the
// signing public key of its signing block (review 25.4 A2: approving the
// code approves the signing key a vouch pins). A record without a pq or a
// signing block has no v2 code.
func MachineCodeV2(m *types.MachineInfo) (string, error) {
	if m == nil || m.Signing == nil {
		return "", errors.New("machine code: the machine has no signing key")
	}
	pub, err := members.PublicFrom(m.Signing.Public)
	if err != nil {
		return "", fmt.Errorf("machine code for %s: %w", m.ID, err)
	}
	return MachineCodeWith(m, pub)
}

// MachineCodeWith is the v2 code of m's encryption keys with the signing
// key pub (a device's own key, from its local seed, not the record's).
func MachineCodeWith(m *types.MachineInfo, pub sign.PublicKey) (string, error) {
	der, ek, err := codeKeys(m)
	if err != nil {
		return "", err
	}
	if ek == nil {
		return "", fmt.Errorf("machine code for %s: no pq key", m.ID)
	}
	return hybrid.MachineCodeV2(der, model.AlgMLKEM, ek, pub.Ed25519, pub.MLDSA65)
}

// ApprovalCode is the code a member compares before granting or vouching
// for m: in a signed vault the v2 code when m has a signing block, else the
// v1 code (unsigned vaults never change).
func ApprovalCode(m *types.MachineInfo, signed bool) (string, error) {
	if signed && m != nil && m.Signing != nil {
		return MachineCodeV2(m)
	}
	return MachineCode(m)
}
