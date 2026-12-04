package vaultops

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// KeyInfoFileName is the project's master-key metadata file. It lives next
// to secrets/ (org vault: <project>/keyinfo.json; project vault:
// .nvolt/keyinfo.json).
const KeyInfoFileName = "keyinfo.json"

// secretSuffix marks secret files in secrets/<env>/; other files there are
// not secrets and are left alone.
const secretSuffix = ".enc.json"

// rotateTmpSuffix names the files Rotate writes before renaming them into
// place. After a crash they hold the new secrets / new-key wraps (see
// ApplyRotations).
const rotateTmpSuffix = ".rotate.tmp"

// rename is os.Rename; tests swap it to inject failures.
var rename = os.Rename

// KeyInfoPath returns the path of the project's keyinfo.json.
func (v Vault) KeyInfoPath() string {
	return filepath.Join(filepath.Dir(v.SecretsDir), KeyInfoFileName)
}

// fileWrite is one file a rotation replaces: new content, and the old
// content (nil: the file did not exist) to restore on failure.
type fileWrite struct {
	path     string
	data     []byte
	old      []byte
	existed  bool
	isSecret bool
}

// RotatePlan is one environment's rotation, fully computed in memory by
// PrepareRotate: every secret re-encrypted under the new key and the new key
// wrapped for every machine that has access. Nothing is written until
// ApplyRotations. It holds ciphertexts and wraps only, no key material.
type RotatePlan struct {
	v         Vault
	env       string
	grantedBy string
	secrets   []fileWrite
	wraps     []fileWrite
	marker    bool // a v2 wrap needs the hybrid marker
	machines  []string
	stale     []string
}

// Env is the plan's environment.
func (p *RotatePlan) Env() string { return p.env }

// Secrets is the number of secrets the plan re-encrypts.
func (p *RotatePlan) Secrets() int { return len(p.secrets) }

// Machines lists the machines the new key is wrapped for (sorted).
func (p *RotatePlan) Machines() []string { return append([]string(nil), p.machines...) }

// Stale lists wrap files of machines no longer in machines/. They are left
// as they are (they hold the old key, which opens nothing after the
// rotation) and nothing is wrapped for them.
func (p *RotatePlan) Stale() []string { return append([]string(nil), p.stale...) }

// Rotate replaces env's master key oldKey with newKey: every secret in env
// is decrypted with oldKey and re-encrypted with newKey, the new key is
// wrapped (per policy: v2 for machines with a pq block, v1 otherwise, or a
// refusal) for every registered machine that has a wrap file in env, and
// keyinfo.json is updated. The access list is unchanged. Any failure before
// the writes (a secret that does not decrypt, a machine the policy refuses)
// leaves every file as it was; see ApplyRotations for the write phase. The
// caller owns and zeroes oldKey and newKey.
func (v Vault) Rotate(env string, oldKey, newKey []byte, grantedBy string) error {
	p, err := v.PrepareRotate(env, oldKey, newKey, grantedBy)
	if err != nil {
		return err
	}
	return ApplyRotations(p)
}

// PrepareRotate computes env's rotation in memory, reading but never writing
// files. It fails if any secret does not decrypt with oldKey or any machine
// with access cannot be wrapped for (CheckAll).
func (v Vault) PrepareRotate(env string, oldKey, newKey []byte, grantedBy string) (*RotatePlan, error) {
	if env == "" || strings.ContainsAny(env, `/\`) || env == "." || env == ".." {
		return nil, fmt.Errorf("rotate: invalid environment %q", env)
	}
	if len(oldKey) != 32 || len(newKey) != 32 {
		return nil, errors.New("rotate: master keys must be 32 bytes")
	}
	if string(oldKey) == string(newKey) {
		return nil, errors.New("rotate: new master key equals the old one")
	}
	p := &RotatePlan{v: v, env: env, grantedBy: grantedBy}

	// Who has access: registered machines with a wrap file in env.
	vers, err := v.WrapVersions(env)
	if err != nil {
		return nil, fmt.Errorf("cannot read who has access to %s: %w", env, err)
	}
	if len(vers) == 0 {
		return nil, fmt.Errorf("rotate: no machine has access to environment %q", env)
	}
	ms, err := v.ListMachines()
	if err != nil {
		return nil, fmt.Errorf("failed to list machines: %w", err)
	}
	registered := map[string]bool{}
	var targets []*types.MachineInfo
	for _, m := range ms {
		registered[m.ID] = true
		if _, ok := vers[m.ID]; ok {
			targets = append(targets, m)
		}
	}
	for id := range vers {
		if !registered[id] {
			p.stale = append(p.stale, id)
		}
	}
	sort.Strings(p.stale)
	if len(targets) == 0 {
		return nil, fmt.Errorf("rotate: no registered machine has access to environment %q", env)
	}
	if err := v.CheckAll(targets); err != nil {
		return nil, err
	}

	// Re-encrypt every secret.
	dir := filepath.Join(v.SecretsDir, env)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read directory %s: %w", dir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, secretSuffix) {
			continue
		}
		key := strings.TrimSuffix(name, secretSuffix)
		path := filepath.Join(dir, name)
		old, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read secret %s: %w", key, err)
		}
		data, err := reencryptSecret(old, oldKey, newKey)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", key, err)
		}
		p.secrets = append(p.secrets, fileWrite{path: path, data: data, old: old, existed: true, isSecret: true})
	}

	// Wrap the new key for every machine with access.
	for _, m := range targets {
		var data []byte
		if m.PQ != nil {
			data, err = v.wrapV2(m, env, newKey, grantedBy)
			p.marker = true
		} else {
			data, err = wrapV1(m, newKey, grantedBy)
		}
		if err != nil {
			return nil, err
		}
		path := v.wrapPath(env, m.ID)
		old, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read wrapped key for %s: %w", m.ID, err)
		}
		p.wraps = append(p.wraps, fileWrite{path: path, data: data, old: old, existed: true})
		p.machines = append(p.machines, m.ID)
	}
	return p, nil
}

// ApplyRotations writes the plans (all of one vault) as one unit and records
// one rotation in keyinfo.json (version+1, last_rotated, one history entry
// naming the envs and grantedBy).
//
// Phase 1 writes every new file to <path>.rotate.tmp; a failure removes the
// temp files and leaves the vault unchanged. Phase 2 renames them into place:
// the hybrid marker (if a v2 wrap needs it), then all secrets, then all
// wraps, then keyinfo.json. A rename failure puts the replaced files' old
// content back and removes the remaining temp files.
//
// A crash (power loss, kill) during phase 2 leaves a vault that git can
// restore (nothing is committed before ApplyRotations returns) and, without
// git, one where nothing is lost: while secrets are being renamed, the
// not-yet-renamed secrets are still under the old key, which the old wraps
// in place hold, and the renamed ones are under the new key, which the
// <id>.json.rotate.tmp wraps hold; once the wraps are being renamed every
// secret is new and each machine's new-key wrap is either in place or its
// .rotate.tmp file. Recovery: rename the leftover *.rotate.tmp files over
// their targets (or `git checkout` the vault).
func ApplyRotations(plans ...*RotatePlan) error {
	if len(plans) == 0 {
		return nil
	}
	v := plans[0].v
	seen := map[string]bool{}
	var envs []string
	for _, p := range plans {
		if p == nil {
			return errors.New("rotate: nil plan")
		}
		if p.v != v {
			return errors.New("rotate: plans from different vaults")
		}
		if seen[p.env] {
			return fmt.Errorf("rotate: environment %s planned twice", p.env)
		}
		seen[p.env] = true
		envs = append(envs, p.env)
	}

	var writes []fileWrite
	needMarker := false
	for _, p := range plans {
		needMarker = needMarker || p.marker
	}
	markerPath := filepath.Join(v.MachinesDir, model.MarkerFileName)
	if needMarker && !exists(markerPath) {
		writes = append(writes, fileWrite{path: markerPath, data: model.MarkerContent(isProjectVault(v.MachinesDir))})
	}
	for _, p := range plans {
		writes = append(writes, p.secrets...)
	}
	for _, p := range plans {
		writes = append(writes, p.wraps...)
	}
	ki, err := nextKeyInfo(v.KeyInfoPath(), envs, plans[0].grantedBy)
	if err != nil {
		return err
	}
	writes = append(writes, ki)

	// Phase 1: temp files.
	for i, w := range writes {
		if err := writeTemp(w.path+rotateTmpSuffix, w.data); err != nil {
			removeTemps(writes[:i+1])
			return fmt.Errorf("rotate: nothing changed: %w", err)
		}
	}
	// Phase 2: rename into place.
	for i, w := range writes {
		if err := rename(w.path+rotateTmpSuffix, w.path); err != nil {
			rerr := restore(writes[:i])
			removeTemps(writes[i:])
			if rerr != nil {
				return fmt.Errorf("rotate: failed to replace %s: %w; restoring the old files failed too: %v", w.path, err, rerr)
			}
			return fmt.Errorf("rotate: failed to replace %s (old files restored): %w", w.path, err)
		}
	}
	return nil
}

// nextKeyInfo reads keyinfo.json (absent: the project's first key, version
// 1, created now) and returns its rotated successor.
func nextKeyInfo(path string, envs []string, grantedBy string) (fileWrite, error) {
	now := time.Now().UTC().Truncate(time.Second)
	w := fileWrite{path: path}
	ki := types.KeyInfo{Version: 1, CreatedAt: now}
	old, err := os.ReadFile(path)
	switch {
	case err == nil:
		w.old, w.existed = old, true
		ki = types.KeyInfo{}
		if err := json.Unmarshal(old, &ki); err != nil {
			return w, fmt.Errorf("failed to parse %s: %w", path, err)
		}
		if ki.Version < 1 {
			ki.Version = 1
		}
	case !errors.Is(err, os.ErrNotExist):
		return w, fmt.Errorf("failed to read %s: %w", path, err)
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return w, fmt.Errorf("failed to generate key id: %w", err)
	}
	ki.Version++
	ki.KeyID = hex.EncodeToString(id)
	ki.LastRotated = now
	ki.RotationHistory = append(ki.RotationHistory, fmt.Sprintf("%s v%d key_id=%s envs=%s by=%s",
		now.Format(time.RFC3339), ki.Version, ki.KeyID, strings.Join(envs, ","), grantedBy))
	data, err := json.MarshalIndent(&ki, "", "  ")
	if err != nil {
		return w, err
	}
	w.data = data
	return w, nil
}

func writeTemp(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, filePerm)
}

func removeTemps(ws []fileWrite) {
	for _, w := range ws {
		_ = os.Remove(w.path + rotateTmpSuffix)
	}
}

// restore puts back the old content of files already renamed into place.
func restore(ws []fileWrite) error {
	var errs []error
	for _, w := range ws {
		var err error
		if w.existed {
			err = writeAtomic(w.path, w.old)
		} else {
			err = os.Remove(w.path)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("%s: %w", w.path, err))
		}
	}
	return errors.Join(errs...)
}

// reencryptSecret opens an EncryptedSecret file (version 2: AES-256-GCM,
// base64 ciphertext||tag and nonce) with oldKey and seals the plaintext
// under newKey with a fresh nonce, in the same format.
func reencryptSecret(data, oldKey, newKey []byte) ([]byte, error) {
	var es types.EncryptedSecret
	if err := json.Unmarshal(data, &es); err != nil {
		return nil, fmt.Errorf("failed to parse: %w", err)
	}
	if es.Version != 2 {
		return nil, fmt.Errorf("unsupported secret version: %d", es.Version)
	}
	ct, err := base64.StdEncoding.DecodeString(es.Data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(es.Nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to decode nonce: %w", err)
	}
	oldGCM, err := newGCM(oldKey)
	if err != nil {
		return nil, err
	}
	if len(nonce) != oldGCM.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size %d", len(nonce))
	}
	pt, err := oldGCM.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("does not decrypt with the current master key")
	}
	defer clear(pt)
	sealer, err := newGCM(newKey)
	if err != nil {
		return nil, err
	}
	newNonce := make([]byte, sealer.NonceSize())
	if _, err := rand.Read(newNonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	return json.MarshalIndent(&types.EncryptedSecret{
		Version: 2,
		Data:    base64.StdEncoding.EncodeToString(sealer.Seal(nil, newNonce, pt, nil)),
		Nonce:   base64.StdEncoding.EncodeToString(newNonce),
	}, "", "  ")
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return cipher.NewGCM(block)
}
