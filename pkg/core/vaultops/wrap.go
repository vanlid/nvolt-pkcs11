package vaultops

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

func keyType(m *types.MachineInfo) string {
	if m.KeyType == "" {
		return "rsa"
	}
	return m.KeyType
}

// keyDesc names a keytype.Classify result for refusal messages.
func keyDesc(kt string) string {
	switch kt {
	case keytype.RSA:
		return "RSA"
	case keytype.P256:
		return "P-256"
	case keytype.P384:
		return "P-384"
	case keytype.P521:
		return "P-521"
	case keytype.X25519:
		return "X25519"
	}
	return kt
}

func spkiFromPEM(s string) ([]byte, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unexpected PEM block type: %s", block.Type)
	}
	return block.Bytes, nil
}

// CheckWrappable reports, without writing anything, whether WrapFor would
// accept m: no downgrade of a machine that held a hybrid wrap, vault policy
// (hybrid refuses every pq-less machine), key type, public key (PEM/SPKI) and
// pq block.
// Callers wrapping for several machines run it for all of them first, so a
// refusal never leaves a vault where only some machines hold the new key.
func (v Vault) CheckWrappable(m *types.MachineInfo) error {
	if m == nil || m.ID == "" {
		return errors.New("wrap: machine without id")
	}
	kt := keyType(m)
	if m.PQ == nil {
		if err := v.checkNoDowngrade(m); err != nil {
			return err
		}
		pol, err := model.LoadPolicy(v.machinesParent())
		if err != nil {
			return err
		}
		if pol.MinScheme == "hybrid" {
			return fmt.Errorf("machine %s needs `pqvolt machine upgrade` (vault policy: hybrid)", m.ID)
		}
		// Policy v1: a pq-less machine gets a classical wrap (RSA: upstream
		// v1 format; EC/X25519: classical-v1). ML-KEM is never forced by the
		// key type.
	}
	der, err := spkiFromPEM(m.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	switch kt {
	case keytype.RSA, keytype.P256, keytype.P384, keytype.P521, keytype.X25519:
	default:
		return fmt.Errorf("machine %s: unknown key_type %q", m.ID, kt)
	}
	// The public key must be of the declared type (an EC key is never treated
	// as RSA or the other curve) and of a supported size (RSA >= 2048 bits).
	got, _, supported, reason := keytype.Classify(der)
	if got != kt {
		return fmt.Errorf("machine %s: key_type %s but public key is %s", m.ID, kt, keyDesc(got))
	}
	if !supported {
		return fmt.Errorf("machine %s: %s", m.ID, reason)
	}
	if m.PQ != nil {
		if m.PQ.Alg != model.AlgMLKEM {
			return fmt.Errorf("machine %s: unsupported pq.alg %q", m.ID, m.PQ.Alg)
		}
		ek, err := base64.StdEncoding.DecodeString(m.PQ.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to decode pq public key for %s: %w", m.ID, err)
		}
		if _, err := mlkem.NewEncapsulationKey768(ek); err != nil {
			return fmt.Errorf("machine %s: bad pq public key: %w", m.ID, err)
		}
	}
	return nil
}

// WrapFor wraps masterKey for machine m in environment env and writes
// wrapped_keys/<env>/<id>.json. A machine with a pq block gets a v2 (hybrid)
// wrap; under vault policy v1 a machine without pq gets a classical wrap: the
// upstream v1 format for RSA, the classical-v1 format (version 2, no pq part)
// for EC/X25519. Every version-2 wrap writes the fail-closed marker first.
func (v Vault) WrapFor(m *types.MachineInfo, env string, masterKey []byte, grantedBy string) error {
	if err := v.CheckWrappable(m); err != nil {
		return err
	}
	data, marker, err := v.wrapData(m, env, masterKey, grantedBy)
	if err != nil {
		return err
	}
	if marker {
		// Marker first: once a version-2 file exists, old binaries must
		// already fail closed.
		if err := v.ensureMarker(); err != nil {
			return fmt.Errorf("failed to write hybrid marker: %w", err)
		}
	}
	if err := writeAtomic(v.wrapPath(env, m.ID), data); err != nil {
		return fmt.Errorf("failed to save wrapped key for %s: %w", m.ID, err)
	}
	return nil
}

// wrapV1 is the unchanged v1 format: RSA-OAEP-SHA256 of the master key.
func wrapV1(m *types.MachineInfo, masterKey []byte, grantedBy string) ([]byte, error) {
	der, err := spkiFromPEM(m.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	rpub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("failed to decode public key for %s: not an RSA public key", m.ID)
	}
	if n := rpub.N.BitLen(); n < keytype.MinRSABits || n > keytype.MaxRSABits {
		return nil, fmt.Errorf("machine %s: RSA-%d key not supported (need %d..%d bits)", m.ID, n, keytype.MinRSABits, keytype.MaxRSABits)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rpub, masterKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap key for %s: %w", m.ID, err)
	}
	return json.MarshalIndent(&types.WrappedKey{
		MachineID:            m.ID,
		PublicKeyFingerprint: m.Fingerprint,
		WrappedKey:           base64.StdEncoding.EncodeToString(ct),
		GrantedBy:            grantedBy,
		GrantedAt:            m.CreatedAt, // as v1 always did
	}, "", "  ")
}

func (v Vault) wrapV2(m *types.MachineInfo, env string, masterKey []byte, grantedBy string) ([]byte, error) {
	if m.PQ.Alg != model.AlgMLKEM {
		return nil, fmt.Errorf("machine %s: unsupported pq.alg %q", m.ID, m.PQ.Alg)
	}
	der, err := spkiFromPEM(m.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	pqPub, err := base64.StdEncoding.DecodeString(m.PQ.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode pq public key for %s: %w", m.ID, err)
	}
	s, err := hybrid.Wrap(
		hybrid.Recipient{KeyType: keyType(m), ClassicalPub: der, PQPub: pqPub},
		hybrid.Context{MachineID: m.ID, Project: v.Project, Environment: env},
		masterKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap key for %s: %w", m.ID, err)
	}
	b64 := base64.StdEncoding.EncodeToString
	pqFP := m.PQ.Fingerprint
	if pqFP == "" {
		pqFP = hybrid.Fingerprint(pqPub)
	}
	return json.MarshalIndent(&model.WrappedKeyV2{
		Version:    2,
		Scheme:     model.SchemeV2,
		MachineID:  m.ID,
		Classical:  model.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(s.ClassicalCT)},
		PQ:         model.AlgCT{Alg: s.PQAlg, PublicKeyFingerprint: pqFP, CT: b64(s.PQCT)},
		Nonce:      b64(s.Nonce),
		WrappedKey: b64(s.Ciphertext),
		GrantedBy:  grantedBy,
		GrantedAt:  m.CreatedAt, // same convention as v1
	}, "", "  ")
}

// wrapData builds m's wrap file content for env (no checks, no writes):
// hybrid for a pq machine, classical-v1 for a pq-less EC/X25519 machine,
// upstream v1 for a pq-less RSA machine. marker reports a version-2 file.
func (v Vault) wrapData(m *types.MachineInfo, env string, masterKey []byte, grantedBy string) (data []byte, marker bool, err error) {
	switch {
	case m.PQ != nil:
		data, err = v.wrapV2(m, env, masterKey, grantedBy)
		return data, true, err
	case keyType(m) != keytype.RSA:
		data, err = v.wrapClassical(m, env, masterKey, grantedBy)
		return data, true, err
	}
	data, err = wrapV1(m, masterKey, grantedBy)
	return data, false, err
}

// wrapClassical writes the classical-v1 wrap (EC/X25519 machine, no pq).
func (v Vault) wrapClassical(m *types.MachineInfo, env string, masterKey []byte, grantedBy string) ([]byte, error) {
	der, err := spkiFromPEM(m.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key for %s: %w", m.ID, err)
	}
	s, err := hybrid.WrapClassical(
		hybrid.Recipient{KeyType: keyType(m), ClassicalPub: der},
		hybrid.Context{MachineID: m.ID, Project: v.Project, Environment: env},
		masterKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap key for %s: %w", m.ID, err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return json.MarshalIndent(&model.WrappedKeyV2{
		Version:    2,
		Scheme:     model.SchemeClassical,
		MachineID:  m.ID,
		Classical:  model.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(s.ClassicalCT)},
		Nonce:      b64(s.Nonce),
		WrappedKey: b64(s.Ciphertext),
		GrantedBy:  grantedBy,
		GrantedAt:  m.CreatedAt,
	}, "", "  ")
}

// Grant wraps masterKey for machineID unless it already has a wrap file in
// env. It reports whether access was newly granted.
func (v Vault) Grant(env, machineID string, masterKey []byte, grantedBy string) (bool, error) {
	m, err := v.findMachine(machineID)
	if err != nil {
		return false, err
	}
	if exists(v.wrapPath(env, machineID)) {
		replaced, foreign := v.wrapKeyState(env, m)
		if foreign != "" {
			return false, fmt.Errorf("machine %s's wrap in '%s' was made for pq key %s, which its listed key %s does not replace; "+
				"refusing to overwrite it (the vault's machine file may be behind or rolled back)", machineID, env, foreign, m.PQ.Fingerprint)
		}
		if !replaced {
			return false, nil
		}
	}
	if err := v.WrapFor(m, env, masterKey, grantedBy); err != nil {
		return false, err
	}
	return true, nil
}

// RewrapExisting rewraps masterKey for every machine that already has a wrap
// file in env, plus grantedBy itself. No new access is granted.
func (v Vault) RewrapExisting(env string, masterKey []byte, grantedBy string) error {
	ms, err := v.ListMachines()
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}
	if len(ms) == 0 {
		return errors.New("no machines found in vault")
	}
	var targets []*types.MachineInfo
	for _, m := range ms {
		if m.ID == grantedBy || exists(v.wrapPath(env, m.ID)) {
			targets = append(targets, m)
		}
	}
	return v.WrapAll(targets, env, masterKey, grantedBy)
}

// WrapAll checks every machine with CheckWrappable before writing anything,
// then wraps masterKey for each. A refusal writes nothing (no wrap, no marker).
//
// The writes are staged (rc2 item 25 C): every wrap is computed in memory,
// then all new files (hybrid marker first when needed, then the wraps) are
// written to <path>.rotate.tmp and fsynced, the files they replace copied to
// <path>.rotate.old, and only then renamed into place. An I/O error at any
// point (reported by a syscall) restores the previous set of wrap files and
// removes a new marker. A crash (power loss, kill) during the renames is not
// restored automatically: the staged files then block writers until
// recovered (CheckNoRotationLeftovers, RecoveryHint, whose message says
// "interrupted key rotation"). Following the hint restores the replaced
// wraps; wraps that were newly created stay (as may the marker). That is
// harmless: they hold the same master key as the rest of the environment,
// i.e. a grant that had been requested anyway.
func (v Vault) WrapAll(ms []*types.MachineInfo, env string, masterKey []byte, grantedBy string) error {
	if err := v.CheckAll(ms); err != nil {
		return err
	}
	// Staging reuses the rotation suffixes: never overwrite the .rotate.old
	// recovery copies an interrupted rotation (or WrapAll) left behind.
	if err := v.CheckNoRotationLeftovers(); err != nil {
		return err
	}
	var wraps []fileWrite
	needMarker := false
	seen := map[string]bool{}
	for _, m := range ms {
		if seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		data, marker, err := v.wrapData(m, env, masterKey, grantedBy)
		if err != nil {
			return err
		}
		needMarker = needMarker || marker
		w := fileWrite{path: v.wrapPath(env, m.ID), data: data}
		old, err := os.ReadFile(w.path)
		switch {
		case err == nil:
			w.old, w.existed = old, true
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("failed to read wrapped key for %s: %w", m.ID, err)
		}
		wraps = append(wraps, w)
	}
	var writes []fileWrite
	if needMarker {
		// Marker first: once a version-2 file exists, old binaries must
		// already fail closed.
		markerPath := filepath.Join(v.MachinesDir, model.MarkerFileName)
		if !exists(markerPath) {
			writes = append(writes, fileWrite{path: markerPath, data: model.MarkerContent(isProjectVault(v.MachinesDir)), isMarker: true})
		}
	}
	writes = append(writes, wraps...)
	if len(writes) == 0 {
		return nil
	}
	if err := applyWrites("wrap", writes); err != nil {
		return fmt.Errorf("failed to save wrapped keys: %w", err)
	}
	return nil
}

// CheckAll runs CheckWrappable for every machine and joins the refusals.
func (v Vault) CheckAll(ms []*types.MachineInfo) error {
	var errs []error
	for _, m := range ms {
		if err := v.CheckWrappable(m); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// checkNoDowngrade refuses a machine without a pq block that evidently was a
// hybrid machine: it holds a hybrid (hybrid-v1) wrap in some env of this
// vault. Its machines/<id>.json lost the pq block (bad merge, hand edit, old
// binary rewrite); a classical wrap would silently downgrade it.
// (Before item 20F an EC machine without pq in a marker vault was also taken
// as proof; EC machines may now legitimately be classical-only.)
//
// A Secure Enclave machine gets its ML-KEM key from `machine init`, so one
// without a pq block is always a downgrade.
func (v Vault) checkNoDowngrade(m *types.MachineInfo) error {
	if isSecureEnclave(m) {
		return fmt.Errorf("machine %s is a Secure Enclave machine, which always has a pq key, but its pq block is missing; restore machines/%s.json", m.ID, m.ID)
	}
	had, err := v.hasHybridWrap(m.ID)
	if err != nil {
		return err
	}
	if had {
		return fmt.Errorf("machine %s previously had a v2 wrap but its pq block is missing; re-run `pqvolt machine upgrade --force` or restore machines/%s.json", m.ID, m.ID)
	}
	return nil
}

// isSecureEnclave reports key_source.source == secure-enclave: a machine
// that always has a pq key (pq required).
func isSecureEnclave(m *types.MachineInfo) bool {
	return m != nil && m.KeySource != nil && m.KeySource.Source == types.KeySourceSecureEnclave
}

// pqRequired reports whether m has, or must have, a pq key.
func pqRequired(m *types.MachineInfo) bool {
	return m != nil && (m.PQ != nil || isSecureEnclave(m))
}

// allWrappedKeysDirs returns this vault's wrapped-keys directory and, in an
// org vault, those of every other project (<root>/<project>/wrapped_keys):
// machines are vault-wide, so a hybrid wrap in any project is evidence.
func (v Vault) allWrappedKeysDirs() ([]string, error) {
	dirs := []string{v.WrappedKeysDir}
	if v.Project == "" {
		return dirs, nil
	}
	root := v.machinesParent()
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("failed to read directory %s: %w", root, err)
	}
	base := filepath.Base(v.WrappedKeysDir)
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == filepath.Base(v.MachinesDir) {
			continue
		}
		d := filepath.Join(root, e.Name(), base)
		if d == v.WrappedKeysDir {
			continue
		}
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			dirs = append(dirs, d)
		}
	}
	return dirs, nil
}

// hasHybridWrap reports whether machineID has a hybrid (hybrid-v1) wrap file
// in any env of the vault (in an org vault: of any project). Unparsable files
// are not counted (they prove nothing); unreadable ones are an error.
func (v Vault) hasHybridWrap(machineID string) (bool, error) {
	dirs, err := v.allWrappedKeysDirs()
	if err != nil {
		return false, err
	}
	for _, dir := range dirs {
		envs, err := (Vault{WrappedKeysDir: dir}).envs()
		if err != nil {
			return false, err
		}
		for _, env := range envs {
			b, err := os.ReadFile(filepath.Join(dir, env, machineID+".json"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return false, fmt.Errorf("failed to read wrapped key for %s in %s: %w", machineID, env, err)
			}
			if wrapVersion(b) >= 2 && wrapScheme(b) != model.SchemeClassical {
				return true, nil
			}
		}
	}
	return false, nil
}

// wrapScheme returns the "scheme" field of a wrap file ("" if absent).
func wrapScheme(b []byte) string {
	var head struct {
		Scheme string `json:"scheme"`
	}
	if json.Unmarshal(b, &head) != nil {
		return ""
	}
	return head.Scheme
}

// wrapVersion returns the "version" field of a wrap file (0 if absent or
// unparsable).
func wrapVersion(b []byte) int {
	var head struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(b, &head) != nil {
		return 0
	}
	return head.Version
}

// wrapKeyState inspects an existing hybrid wrap against the machine's
// listed pq key (rc2 item 24 review 5): replaced = made for a key the
// listed key replaced (pq.replaces), so granting again must replace it or
// the machine stays locked out; foreign = the wrap's key fingerprint when it
// is neither the listed key nor one it replaced (never overwritten).
func (v Vault) wrapKeyState(env string, m *types.MachineInfo) (replaced bool, foreign string) {
	if m.PQ == nil || m.PQ.Fingerprint == "" {
		return false, ""
	}
	data, err := os.ReadFile(v.wrapPath(env, m.ID))
	if err != nil {
		return false, ""
	}
	_, w2, err := model.ParseWrapped(data)
	if err != nil || w2 == nil || w2.IsClassical() {
		return false, ""
	}
	fp := w2.PQ.PublicKeyFingerprint
	switch {
	case fp == m.PQ.Fingerprint:
		return false, ""
	case m.PQ.ReplacesKey(fp):
		return true, ""
	default:
		return false, fp
	}
}
