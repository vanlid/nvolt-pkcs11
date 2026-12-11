package vaultops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// PrepareRotate computes a signed-vault rotation of env from oldKey (the
// current key) to newKey, in memory: every secret re-encrypted under newKey
// and signed, newKey wrapped for every member holding a verified wrap of the
// current key (after CheckTarget for all: key-swap protection during
// rotation, spec 6) and for by, a new keyinfo/<env>.json with the handover
// signature of the old environment key, and rotation-pending/<env>.json
// deleted. Wrap files of non-members, of older keys or that do not verify
// are reported by Stale and left as they are. Apply writes the plan.
func (s *Signed) PrepareRotate(env string, oldKey, newKey []byte, by Signer) (*RotatePlan, error) {
	return s.prepareSigned(env, oldKey, newKey, by, nil)
}

// PrepareRevoke is PrepareRotate that also cuts the machines in revoke off:
// the new key is not wrapped for them and their wrap files are deleted.
func (s *Signed) PrepareRevoke(env string, oldKey, newKey []byte, by Signer, revoke []string) (*RotatePlan, error) {
	if len(revoke) == 0 {
		return nil, errors.New("revoke: nothing to revoke")
	}
	return s.prepareSigned(env, oldKey, newKey, by, revoke)
}

func (s *Signed) prepareSigned(env string, oldKey, newKey []byte, by Signer, revoke []string) (*RotatePlan, error) {
	if err := checkName("environment", env); err != nil {
		return nil, fmt.Errorf("rotate: %w", err)
	}
	if len(oldKey) != 32 || len(newKey) != 32 {
		return nil, errors.New("rotate: master keys must be 32 bytes")
	}
	if string(oldKey) == string(newKey) {
		return nil, errors.New("rotate: new master key equals the old one")
	}
	if err := s.CheckNoRotationLeftovers(); err != nil {
		return nil, err
	}
	if err := s.checkBy(by); err != nil {
		return nil, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return nil, err
	}
	if id, err := sign.MasterKeyID(oldKey); err != nil || id != es.KeyID {
		return nil, fmt.Errorf("rotate: the old master key is not %s's current key", es.Label)
	}
	p := &RotatePlan{v: s.Vault, env: env, grantedBy: by.MachineID}

	// Who has access: members with a verified wrap of the current key.
	holders, unverified, err := s.signedHolders(env, es)
	if err != nil {
		return nil, err
	}
	p.stale = append(p.stale, unverified...)
	access := map[string]bool{}
	for _, id := range holders {
		w, _ := os.ReadFile(s.wrapPath(env, id))
		wk, err := s.verifyWrap(env, id, w, es)
		st := s.State.StatusOf(id)
		if err != nil || wk.KeyID != es.KeyID || (st != members.StatusMember && st != members.StatusPending) {
			p.stale = append(p.stale, id)
			continue
		}
		access[id] = true
	}
	revoked := map[string]bool{}
	for _, id := range revoke {
		if id == by.MachineID {
			return nil, fmt.Errorf("revoke: machine %s cannot revoke itself (run it from another machine with access)", id)
		}
		if !access[id] && !contains(p.stale, id) {
			return nil, fmt.Errorf("revoke: machine %s has no access to environment %s", id, env)
		}
		if revoked[id] {
			continue
		}
		revoked[id] = true
		path := s.wrapPath(env, id)
		old, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read wrapped key for %s: %w", id, err)
		}
		p.removes = append(p.removes, fileWrite{path: path, old: old, existed: true, remove: true})
		p.revoked = append(p.revoked, id)
		delete(access, id)
		p.stale = remove(p.stale, id)
	}
	sort.Strings(p.revoked)
	sort.Strings(p.stale)
	access[by.MachineID] = true
	var ids []string
	for id := range access {
		ids = append(ids, id)
	}
	targets, err := s.checkTargets(ids)
	if err != nil {
		return nil, err
	}

	// The new keyinfo with the handover, and the new environment state.
	kiPath := s.keyInfoPath(env)
	kiData, err := BuildKeyInfo(s.Project, env, newKey, es.Info, oldKey, by, s.VaultID, s.prefix()+model.KeyInfoDir+"/"+env+".json")
	if err != nil {
		return nil, err
	}
	info, _, err := s.verifyKeyInfo(env, kiData)
	if err != nil {
		return nil, fmt.Errorf("signed vault: refusing to write a keyinfo that does not verify: %w", err)
	}
	newPub, _ := members.PublicFrom(info.EnvPublic)
	newES := &EnvState{Label: es.Label, KeyID: info.KeyID, Public: newPub, Older: map[string]sign.PublicKey{es.KeyID: es.Public}, Info: info}
	for k, v := range es.Older {
		newES.Older[k] = v
	}

	// Re-encrypt every secret.
	dir := filepath.Join(s.SecretsDir, env)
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
		sec, err := s.verifySecret(env, key, old, es)
		if err != nil {
			return nil, err
		}
		if sec.KeyID != es.KeyID {
			return nil, staleSecretErr(key, es.Label, sec.KeyID, es.KeyID)
		}
		value, err := OpenSecretV3(old, oldKey, s.Project, env, key)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", key, err)
		}
		data, err := s.sealSigned(env, key, value, newKey, newES, by)
		if err != nil {
			return nil, err
		}
		p.secrets = append(p.secrets, fileWrite{path: path, data: data, old: old, existed: true, isSecret: true})
	}

	// Wrap the new key for every machine with access.
	for _, m := range targets {
		data, err := s.wrapV3(m, env, newKey, newES, by)
		if err != nil {
			return nil, err
		}
		path := s.wrapPath(env, m.ID)
		w := fileWrite{path: path, data: data}
		if old, err := os.ReadFile(path); err == nil {
			w.old, w.existed = old, true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		p.wraps = append(p.wraps, w)
		p.machines = append(p.machines, m.ID)
	}

	sp := &signedPlan{keyinfo: fileWrite{path: kiPath, data: kiData}}
	if old, err := os.ReadFile(kiPath); err == nil {
		sp.keyinfo.old, sp.keyinfo.existed = old, true
	}
	if old, err := os.ReadFile(s.pendingPath(env)); err == nil {
		sp.pending = &fileWrite{path: s.pendingPath(env), old: old, existed: true, remove: true}
	}
	p.signed = sp
	return p, nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func remove(xs []string, x string) []string {
	var out []string
	for _, y := range xs {
		if y != x {
			out = append(out, y)
		}
	}
	return out
}

// PendingWrite adds entries to rotation-pending/<env>.json (a revoke without
// rotation). It needs env's current master key for the environment
// signature.
func (s *Signed) PendingWrite(env string, mk []byte, by Signer, add []model.PendingEntry) (SignedWrite, error) {
	if err := s.checkBy(by); err != nil {
		return SignedWrite{}, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return SignedWrite{}, err
	}
	if id, err := sign.MasterKeyID(mk); err != nil || id != es.KeyID {
		return SignedWrite{}, fmt.Errorf("signed vault: the master key is not %s's current key", es.Label)
	}
	cur, err := s.RotationPending(env)
	if err != nil {
		return SignedWrite{}, err
	}
	data, err := s.buildPending(env, mk, by, append(append([]model.PendingEntry{}, cur...), add...))
	if err != nil {
		return SignedWrite{}, err
	}
	if _, err := s.verifyPending(env, data, es); err != nil {
		return SignedWrite{}, fmt.Errorf("signed vault: refusing to write a file that does not verify: %w", err)
	}
	return SignedWrite{Path: s.pendingPath(env), Data: data}, nil
}
