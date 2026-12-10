package vaultops

import (
	"crypto/mlkem"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// MachineCode returns the machine code (hybrid.MachineCode) of a machine
// record: over its classical public key (public_key, a PUBLIC KEY PEM that
// must parse as PKIX) and, when the record has a pq block, its ML-KEM-768
// encapsulation key (pq.public_key). The stored fingerprint strings are not
// used. A record whose keys do not decode gives an error (no code), never a
// code over something a wrap would not use.
func MachineCode(m *types.MachineInfo) (string, error) {
	if m == nil {
		return "", errors.New("machine code: no machine")
	}
	der, err := spkiFromPEM(m.PublicKey)
	if err != nil {
		return "", fmt.Errorf("machine code for %s: %w", m.ID, err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return "", fmt.Errorf("machine code for %s: public key does not parse", m.ID)
	}
	if m.PQ == nil {
		return hybrid.MachineCode(der, "", nil)
	}
	if m.PQ.Alg != model.AlgMLKEM {
		return "", fmt.Errorf("machine code for %s: unsupported pq.alg %q", m.ID, m.PQ.Alg)
	}
	ek, err := base64.StdEncoding.DecodeString(m.PQ.PublicKey)
	if err != nil || len(ek) != mlkem.EncapsulationKeySize768 {
		return "", fmt.Errorf("machine code for %s: pq public key is not an ML-KEM-768 key", m.ID)
	}
	return hybrid.MachineCode(der, model.AlgMLKEM, ek)
}
