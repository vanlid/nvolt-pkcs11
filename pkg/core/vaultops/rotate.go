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

// rotateOldSuffix names the staged old contents of the files Rotate
// replaces, used to restore them (see ApplyRotations).
const rotateOldSuffix = ".rotate.old"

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
	isMarker bool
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
	if err := v.CheckNoRotationLeftovers(); err != nil {
		return nil, err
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
// Phase 1 stages every file: the new content in <path>.rotate.tmp and, for a
// file being replaced, its current content in <path>.rotate.old (a copy). A
// failure removes the staged files and leaves the vault unchanged. Phase 2
// renames the .rotate.tmp files into place: the hybrid marker (if a v2 wrap
// needs it), then all secrets, then all wraps, then keyinfo.json. On success
// the .rotate.old files are removed.
//
// A rename failure in phase 2 restores by renames only (no new disk space):
// <path>.rotate.old back over each replaced file, secrets first, then wraps
// and keyinfo, the marker last, stopping at the first restore that fails.
// Staged files are removed only after a complete restore. When a restore
// fails, everything still staged stays on disk and the error says how to
// recover; the order guarantees that each secret stays readable: the old
// key is held by each machine's wrap in place or in its .rotate.old, and a
// secret still under the new key implies no wrap was restored, so the new
// key is held by each machine's wrap in place or in its .rotate.tmp.
//
// A crash (power loss, kill) during phase 2 leaves the same kind of state.
// Recovery in both cases (RecoveryHint): rename every *.rotate.old over its
// target, then delete the *.rotate.tmp files; that is the vault before the
// rotation (a new hybrid marker or keyinfo.json may remain, both harmless).
// In git vaults `git checkout` works too: nothing is committed before
// ApplyRotations returns.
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
		writes = append(writes, fileWrite{path: markerPath, data: model.MarkerContent(isProjectVault(v.MachinesDir)), isMarker: true})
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

	// Phase 1: stage new and old contents.
	for i, w := range writes {
		if err := stage(w); err != nil {
			removeStaged(writes[:i+1])
			return fmt.Errorf("rotate: nothing changed: %w", err)
		}
	}
	// Phase 2: rename into place.
	for i, w := range writes {
		if err := rename(w.path+rotateTmpSuffix, w.path); err != nil {
			if rerr := restore(writes[:i]); rerr != nil {
				return fmt.Errorf("rotate: failed to replace %s: %w; restoring the old files failed too: %v; "+
					"the vault is half rotated, do not push: %s", w.path, err, rerr, RecoveryHint)
			}
			removeStaged(writes[i:])
			return fmt.Errorf("rotate: failed to replace %s (old files restored): %w", w.path, err)
		}
	}
	for _, w := range writes {
		_ = os.Remove(w.path + rotateOldSuffix) // best effort; see RotationLeftovers
	}
	return nil
}

// RecoveryHint tells the user how to undo an interrupted rotation.
const RecoveryHint = "rename every *" + rotateOldSuffix + " file over its target (the same path without the suffix), " +
	"then delete the *" + rotateTmpSuffix + " files (in a git vault `git checkout` + deleting both also works)"

// stage writes w's new content to <path>.rotate.tmp and, if w replaces a
// file, that file's content to <path>.rotate.old.
func stage(w fileWrite) error {
	if err := writeTemp(w.path+rotateTmpSuffix, w.data); err != nil {
		return err
	}
	if !w.existed {
		return nil
	}
	// A copy, not a hard link: rename(2) between two links of one inode
	// is a no-op, which would break both restore and the recovery hint.
	return writeTemp(w.path+rotateOldSuffix, w.old)
}

func removeStaged(ws []fileWrite) {
	for _, w := range ws {
		_ = os.Remove(w.path + rotateTmpSuffix)
		_ = os.Remove(w.path + rotateOldSuffix)
	}
}

// restore undoes the renames of ws (files already replaced) by renaming
// <path>.rotate.old back, non-marker files in order first and the marker
// last, stopping at the first failure (see ApplyRotations for why).
func restore(ws []fileWrite) error {
	order := make([]fileWrite, 0, len(ws))
	for _, w := range ws {
		if !w.isMarker {
			order = append(order, w)
		}
	}
	for _, w := range ws {
		if w.isMarker {
			order = append(order, w)
		}
	}
	for _, w := range order {
		var err error
		if w.existed {
			err = rename(w.path+rotateOldSuffix, w.path)
		} else {
			err = os.Remove(w.path)
		}
		if err != nil && !(errors.Is(err, os.ErrNotExist) && !w.existed) {
			return fmt.Errorf("%s: %w", w.path, err)
		}
	}
	return nil
}

// RotationLeftovers lists *.rotate.tmp / *.rotate.old files under the
// project (the directory holding secrets/ and wrapped_keys/) and machines/,
// left by an interrupted rotation. Writers refuse to run while any exist:
// they hold staged wraps/secrets that recovery needs (RecoveryHint), and a
// commit must not pick them up.
func (v Vault) RotationLeftovers() ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, root := range []string{filepath.Dir(v.SecretsDir), v.MachinesDir} {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if (strings.HasSuffix(p, rotateTmpSuffix) || strings.HasSuffix(p, rotateOldSuffix)) && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed to scan %s: %w", root, err)
		}
	}
	sort.Strings(out)
	return out, nil
}

// CheckNoRotationLeftovers returns an error naming the leftovers of an
// interrupted rotation and how to recover, or nil.
func (v Vault) CheckNoRotationLeftovers() error {
	left, err := v.RotationLeftovers()
	if err != nil {
		return err
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("an interrupted key rotation left %d staged file(s), e.g. %s; recover first: %s. "+
		"If that rotation reported success, only *%s files remain: delete them",
		len(left), left[0], RecoveryHint, rotateOldSuffix)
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
