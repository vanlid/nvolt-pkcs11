// Package model holds the JSON types of the nvolt vault formats (v1 and the
// hybrid v2 wrap), the hybrid marker file and the vault policy. It is pure Go.
package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iluxav/nvolt/pkg/core/atomicfile"
	"github.com/iluxav/nvolt/pkg/types"
)

// PQInfo is the ML-KEM public half of a machine key (defined in pkg/types to
// avoid an import cycle).
type PQInfo = types.PQInfo

// Algorithm and scheme identifiers.
const (
	AlgRSAOAEP = "rsa-oaep-sha256"
	AlgP256    = "p256-ecdh"
	// rc2 (items 19-20): additive classical schemes (version-2 wraps only).
	AlgP384   = "p384-ecdh"
	AlgP521   = "p521-ecdh"
	AlgX25519 = "x25519"
	AlgMLKEM  = "ml-kem-768"
	SchemeV2  = "hybrid-v1"
	// SchemeClassical is the classical-only variant of the version-2 wrap
	// (rc2 item 20F): EC/X25519 machines without a pq block in v1-policy
	// vaults. No pq part; HKDF info label "nvolt/wrap/classical-v1".
	SchemeClassical = "classical-v1"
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
	PQ         AlgCT     `json:"pq,omitzero"` // absent in classical-v1 wraps
	Nonce      string    `json:"nonce"`
	WrappedKey string    `json:"wrapped_key"`
	GrantedBy  string    `json:"granted_by"`
	GrantedAt  time.Time `json:"granted_at"`
	// KeyID is the master-key ID (sign.MasterKeyID) of a signed-vault wrap
	// (version 3); empty, and absent from the JSON, in version-2 files.
	KeyID string `json:"key_id,omitempty"`
}

// ValidateSigned checks a signed-vault wrap (version 3): scheme hybrid-v1
// with known algorithms and a 32-hex-digit key_id.
func (w *WrappedKeyV2) ValidateSigned() error {
	if w.Version != 3 {
		return fmt.Errorf("wrapped key: version %d is not a signed-vault wrap", w.Version)
	}
	if w.Scheme != SchemeV2 {
		return fmt.Errorf("wrapped key v3: scheme must be %q", SchemeV2)
	}
	if err := w.validate(); err != nil {
		return err
	}
	if len(w.KeyID) != 32 || strings.Trim(w.KeyID, "0123456789abcdef") != "" {
		return errors.New("wrapped key v3: invalid key_id")
	}
	return nil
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
	case 3:
		// Signed-vault wraps (release 1.0.25.4) are opened only through
		// vaultops.Signed, which verifies their signatures first.
		return nil, nil, errors.New("wrapped key version 3 is a signed-vault wrap: open it through the signed vault")
	default:
		return nil, nil, fmt.Errorf("unsupported wrapped key version %d (upgrade pqvolt)", head.Version)
	}
}

// IsClassical reports whether w is a classical-only (classical-v1) wrap.
func (w *WrappedKeyV2) IsClassical() bool { return w.Scheme == SchemeClassical }

func (w *WrappedKeyV2) validate() error {
	switch w.Scheme {
	case SchemeV2:
	case SchemeClassical:
		switch w.Classical.Alg {
		case AlgP256, AlgP384, AlgP521, AlgX25519:
		case AlgRSAOAEP:
			return fmt.Errorf("wrapped key v2: scheme %q cannot use classical.alg %q (RSA without ML-KEM uses the v1 wrap)", w.Scheme, w.Classical.Alg)
		default:
			return fmt.Errorf("wrapped key v2: missing or unknown classical.alg %q", w.Classical.Alg)
		}
		if w.PQ != (AlgCT{}) {
			return fmt.Errorf("wrapped key v2: scheme %q must not have a pq part", w.Scheme)
		}
		return nil
	default:
		return fmt.Errorf("wrapped key v2: unsupported scheme %q (want %q or %q)", w.Scheme, SchemeV2, SchemeClassical)
	}
	switch w.Classical.Alg {
	case AlgRSAOAEP, AlgP256, AlgP384, AlgP521, AlgX25519:
	default:
		return fmt.Errorf("wrapped key v2: missing or unknown classical.alg %q", w.Classical.Alg)
	}
	if w.PQ.Alg != AlgMLKEM {
		return fmt.Errorf("wrapped key v2: missing or unknown pq.alg %q", w.PQ.Alg)
	}
	return nil
}

// MarkerFileName is written into machines/ once a vault holds v2-era machines.
// The leading '!' sorts it before every machine ID, so directory-order loops
// in old binaries meet it first.
const MarkerFileName = "!requires-nvolt-hybrid.json"

// MarkerMessage is the human-readable part of the marker.
const MarkerMessage = "This vault uses hybrid (post-quantum) keys. Upgrade nvolt (pqvolt/pqvolt >= hybrid release) to write to it."

// markerPEMType is the PEM block type of the marker's public_key: old
// binaries print it in their "unexpected PEM block type" error.
const markerPEMType = "NVOLT HYBRID KEYS REQUIRED - UPGRADE NVOLT"

// MarkerContent returns the marker file content for a vault layout.
//
// Old binaries (pre-hybrid) skip machine files that fail to parse, so an
// unparsable marker would be invisible to them. Instead the marker parses as a
// machine whose public_key is not a PUBLIC KEY PEM (old wrap loops error on
// it) and whose id is the relative path from wrapped_keys/<env>/ back to the
// marker itself: old code checks for an existing wrap at
// wrapped_keys/<env>/<id>.json, finds the marker there for every env, and so
// never prompts for it or skips it. Old push/sync therefore stop with an error
// on the marker (the first machine in directory order) before writing a wrap.
//
// Layouts: org vault = <root>/machines + <root>/<project>/wrapped_keys;
// project vault = .nvolt/.nvolt/machines + .nvolt/.nvolt/wrapped_keys (as the
// CLI writes it; the apps also read .nvolt/machines + .nvolt/wrapped_keys).
func MarkerContent(projectVault bool) []byte {
	return markerContent(markerStem, "UPGRADE-NVOLT-hybrid-keys-required", markerPEMType, MarkerMessage, projectVault)
}

// markerContent builds a machine-shaped marker (see MarkerContent).
func markerContent(stem, hostname, pemType, message string, projectVault bool) []byte {
	id := "../../../machines/" + stem
	if projectVault {
		id = "../../machines/" + stem
	}
	pemKey := "-----BEGIN " + pemType + "-----\n-----END " + pemType + "-----\n"
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(struct {
		Error       string `json:"error"`
		ID          string `json:"id"`
		Hostname    string `json:"hostname"`
		Description string `json:"description"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"public_key"`
	}{message, id, hostname, message, "none", pemKey})
	if err != nil { // cannot happen for plain strings
		panic(err)
	}
	return buf.Bytes()
}

const markerStem = "!requires-nvolt-hybrid"

// IsMarker reports whether a file name (or path) is the marker file.
func IsMarker(filename string) bool {
	return filename != "" && filepath.Base(filename) == MarkerFileName
}

// SignedMarkerFileName is the second fail-closed marker, written into
// machines/ of a signed vault (release 1.0.25.4) next to the hybrid marker.
// It sorts after the hybrid marker ('n' < 'p') and before every machine ID.
const SignedMarkerFileName = "!requires-pqvolt-signed.json"

// SignedMarkerMessage is the human-readable part of the signed marker.
const SignedMarkerMessage = "This vault uses signed changes. Upgrade to pqvolt 1.0.25.4 or later (github.com/pqvolt/pqvolt) to write to it."

const (
	signedMarkerStem    = "!requires-pqvolt-signed"
	signedMarkerPEMType = "PQVOLT SIGNED VAULT - UPGRADE PQVOLT"
)

// SignedMarkerContent is the signed marker's content, built like
// MarkerContent: pqvolt rc2-1.0.25.3 refuse its id (path separators) in
// ListMachines, older builds and upstream fail on its non-PEM public key.
func SignedMarkerContent(projectVault bool) []byte {
	return markerContent(signedMarkerStem, "UPGRADE-PQVOLT-signed-vault", signedMarkerPEMType, SignedMarkerMessage, projectVault)
}

// IsSignedMarker reports whether a file name (or path) is the signed marker.
func IsSignedMarker(filename string) bool {
	return filename != "" && filepath.Base(filename) == SignedMarkerFileName
}

// IsAnyMarker reports whether a file name (or path) is the hybrid or the
// signed marker.
func IsAnyMarker(filename string) bool { return IsMarker(filename) || IsSignedMarker(filename) }

// PolicyFileName lives next to the machines/ directory.
const PolicyFileName = "policy.json"

// Policy is the vault policy. MinScheme is "v1" (default) or "hybrid".
// Signed is true in signed vaults (release 1.0.25.4; one way, never false
// once set); unsigned policies marshal as before.
type Policy struct {
	MinScheme string `json:"min_scheme"`
	Signed    bool   `json:"signed,omitempty"`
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

// SavePolicy writes policy.json into machinesParent atomically (temp + rename).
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
	path := filepath.Join(machinesParent, PolicyFileName)
	return atomicfile.Write(path, append(b, '\n'), 0o644, 0o755)
}
