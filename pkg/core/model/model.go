// Package model holds the JSON types of the nvolt vault formats (v1 and the
// hybrid v2 wrap), the hybrid marker file and the vault policy. It is pure Go.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iluxav/nvolt/pkg/types"
)

// PQInfo is the ML-KEM public half of a machine key (defined in pkg/types to
// avoid an import cycle).
type PQInfo = types.PQInfo

// Algorithm and scheme identifiers.
const (
	AlgRSAOAEP = "rsa-oaep-sha256"
	AlgP256    = "p256-ecdh"
	AlgMLKEM   = "ml-kem-768"
	SchemeV2   = "hybrid-v1"
)

// AlgCT is one lock of a v2 wrap.
type AlgCT struct {
	Alg                  string `json:"alg"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	CT                   string `json:"ct"` // base64
}

// WrappedKeyV2 is the hybrid wrap file (version 2).
type WrappedKeyV2 struct {
	Version    int       `json:"version"`
	Scheme     string    `json:"scheme"`
	MachineID  string    `json:"machine_id"`
	Classical  AlgCT     `json:"classical"`
	PQ         AlgCT     `json:"pq"`
	Nonce      string    `json:"nonce"`
	WrappedKey string    `json:"wrapped_key"`
	GrantedBy  string    `json:"granted_by"`
	GrantedAt  time.Time `json:"granted_at"`
}

// ParseWrapped decodes a wrap file. Exactly one of v1/v2 is non-nil on success.
// Files without a version, or with version 1, are v1 (unknown fields ignored).
func ParseWrapped(data []byte) (v1 *types.WrappedKey, v2 *WrappedKeyV2, err error) {
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, nil, fmt.Errorf("parse wrapped key: %w", err)
	}
	switch head.Version {
	case 0, 1:
		var w types.WrappedKey
		if err := json.Unmarshal(data, &w); err != nil {
			return nil, nil, fmt.Errorf("parse wrapped key v1: %w", err)
		}
		return &w, nil, nil
	case 2:
		var w WrappedKeyV2
		if err := json.Unmarshal(data, &w); err != nil {
			return nil, nil, fmt.Errorf("parse wrapped key v2: %w", err)
		}
		if err := w.validate(); err != nil {
			return nil, nil, err
		}
		return nil, &w, nil
	default:
		return nil, nil, fmt.Errorf("unsupported wrapped key version %d (upgrade nvolt)", head.Version)
	}
}

func (w *WrappedKeyV2) validate() error {
	if w.Scheme != SchemeV2 {
		return fmt.Errorf("wrapped key v2: unsupported scheme %q (want %q)", w.Scheme, SchemeV2)
	}
	switch w.Classical.Alg {
	case AlgRSAOAEP, AlgP256:
	default:
		return fmt.Errorf("wrapped key v2: missing or unknown classical.alg %q", w.Classical.Alg)
	}
	if w.PQ.Alg != AlgMLKEM {
		return fmt.Errorf("wrapped key v2: missing or unknown pq.alg %q", w.PQ.Alg)
	}
	return nil
}

// MarkerFileName is written into machines/ once a vault holds v2-era machines.
// It is deliberately not a valid machine, so old binaries fail closed.
const MarkerFileName = "~requires-nvolt-hybrid.json"

// MarkerContent is the exact content of the marker file.
const MarkerContent = `{"error":"This vault uses hybrid (post-quantum) keys. Upgrade nvolt (vanlid/nvolt-pkcs11 >= hybrid release) to write to it."}`

// IsMarker reports whether a file name (or path) is the marker file.
func IsMarker(filename string) bool {
	return filename != "" && filepath.Base(filename) == MarkerFileName
}

// PolicyFileName lives next to the machines/ directory.
const PolicyFileName = "policy.json"

// Policy is the vault policy. MinScheme is "v1" (default) or "hybrid".
type Policy struct {
	MinScheme string `json:"min_scheme"`
}

func checkScheme(s string) error {
	if s == "v1" || s == "hybrid" {
		return nil
	}
	return fmt.Errorf("policy: invalid min_scheme %q (want \"v1\" or \"hybrid\")", s)
}

// LoadPolicy reads policy.json from machinesParent; absent file or field means v1.
func LoadPolicy(machinesParent string) (Policy, error) {
	b, err := os.ReadFile(filepath.Join(machinesParent, PolicyFileName))
	if errors.Is(err, os.ErrNotExist) {
		return Policy{MinScheme: "v1"}, nil
	}
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("parse %s: %w", PolicyFileName, err)
	}
	if p.MinScheme == "" {
		p.MinScheme = "v1"
	}
	if err := checkScheme(p.MinScheme); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// SavePolicy writes policy.json into machinesParent.
func SavePolicy(machinesParent string, p Policy) error {
	if p.MinScheme == "" {
		p.MinScheme = "v1"
	}
	if err := checkScheme(p.MinScheme); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(machinesParent, PolicyFileName), append(b, '\n'), 0o644)
}
