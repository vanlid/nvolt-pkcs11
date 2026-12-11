package vaultops

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// OptInInput is an existing (unsigned, hybrid) vault switching to signed
// changes: every project of an org vault (or the one project vault), its
// layout, the master key of every environment (label → key), the opting-in
// machine (with its signing block) and its signer.
type OptInInput struct {
	Projects   []Vault
	Layout     string
	MasterKeys map[string][]byte
	By         Signer
	Self       *types.MachineInfo
}

// openSecretV2 decrypts an unsigned vault's secret (version 2, no AAD).
func openSecretV2(data, mk []byte) (string, error) {
	var es types.EncryptedSecret
	if err := json.Unmarshal(data, &es); err != nil {
		return "", fmt.Errorf("failed to parse: %w", err)
	}
	if es.Version != 2 {
		return "", fmt.Errorf("unsupported secret version: %d", es.Version)
	}
	ct, err1 := base64.StdEncoding.DecodeString(es.Data)
	nonce, err2 := base64.StdEncoding.DecodeString(es.Nonce)
	if err1 != nil || err2 != nil {
		return "", errors.New("malformed secret")
	}
	gcm, err := newGCM(mk)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", fmt.Errorf("invalid nonce size %d", len(nonce))
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", errors.New("does not decrypt with the environment's master key")
	}
	defer clear(pt)
	return string(pt), nil
}

// projectEnvs lists a project's environments: wrapped_keys/ and secrets/
// subdirectories.
func projectEnvs(v Vault) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, dir := range []string{v.WrappedKeysDir, v.SecretsDir} {
		envs, err := listDirs(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range envs {
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// PlanOptIn switches an existing vault to signed changes (one way; spec 8).
// It refuses unless every machine has a pq key, every wrap is a hybrid
// (version-2) wrap and MasterKeys covers every environment. Genesis lists
// every current machine: Self with its signing key, every other machine as a
// pending member pinned by its encryption-key fingerprints (even when its
// file already carries a signing block: it signs only after a vouch). Every file is converted and signed
// by Self: secrets v2 → v3 (re-encrypted with AAD and key ID), wraps → v3
// (wrapped again for the same machines), keyinfo.json → keyinfo/<env>.json,
// .rotation-pending.json → rotation-pending/<env>.json (old files removed),
// policy.json signed (hybrid, signed), both markers, Self's machine file
// self-signed. Everything is one Changes for Apply.
func PlanOptIn(in OptInInput) (vaultID string, ch Changes, err error) {
	if len(in.Projects) == 0 {
		return "", Changes{}, errors.New("opt-in: no project")
	}
	first := in.Projects[0]
	for _, v := range in.Projects {
		if filepath.Clean(v.MachinesDir) != filepath.Clean(first.MachinesDir) {
			return "", Changes{}, errors.New("opt-in: projects of different vaults")
		}
		if err := checkLayout(v, in.Layout); err != nil {
			return "", Changes{}, err
		}
		if err := v.CheckNoRotationLeftovers(); err != nil {
			return "", Changes{}, err
		}
	}
	if in.Layout == members.LayoutProject && len(in.Projects) != 1 {
		return "", Changes{}, errors.New("opt-in: a project vault has one project")
	}
	if IsSigned(first) {
		return "", Changes{}, errors.New("vault is already signed")
	}
	if err := checkSelf(in.Self, in.By); err != nil {
		return "", Changes{}, err
	}
	ms, err := first.ListMachines()
	if err != nil {
		return "", Changes{}, err
	}
	var noPQ []string
	var self *types.MachineInfo
	byID := map[string]*types.MachineInfo{}
	for _, m := range ms {
		byID[m.ID] = m
		if m.PQ == nil {
			noPQ = append(noPQ, m.ID)
		}
		if m.ID == in.Self.ID {
			self = m
		}
	}
	if len(noPQ) > 0 {
		return "", Changes{}, fmt.Errorf("signed vaults need a pq key on every machine: %s (run 'pqvolt machine upgrade' on them)", strings.Join(noPQ, ", "))
	}
	if self == nil || self.PublicKey != in.Self.PublicKey || self.PQ.PublicKey != in.Self.PQ.PublicKey {
		return "", Changes{}, fmt.Errorf("opt-in: machine %s is not registered in this vault with these keys", in.Self.ID)
	}

	// Access and wrap checks, all projects first.
	type envJob struct {
		v       Vault
		env     string
		mk      []byte
		holders []string
	}
	var jobs []envJob
	var missing, notHybrid []string
	for _, v := range in.Projects {
		envs, err := projectEnvs(v)
		if err != nil {
			return "", Changes{}, err
		}
		for _, env := range envs {
			label := labelOf(v.Project, env)
			schemes, err := v.WrapSchemes(env)
			if err != nil {
				return "", Changes{}, err
			}
			var holders []string
			for id, sch := range schemes {
				rel := filepath.ToSlash(filepath.Join(strings.TrimPrefix(v.Project+"/", "/"), "wrapped_keys", env, id+".json"))
				if sch != WrapSchemeHybrid {
					notHybrid = append(notHybrid, rel)
					continue
				}
				if byID[id] != nil {
					holders = append(holders, id)
				}
			}
			sort.Strings(holders)
			mk, ok := in.MasterKeys[label]
			if !ok {
				missing = append(missing, label)
			}
			jobs = append(jobs, envJob{v, env, mk, holders})
		}
	}
	if len(notHybrid) > 0 {
		sort.Strings(notHybrid)
		return "", Changes{}, fmt.Errorf("rewrap first: %s (pqvolt rotate)", strings.Join(notHybrid, ", "))
	}
	if len(missing) > 0 {
		return "", Changes{}, fmt.Errorf("the opting-in machine has no access to: %s", strings.Join(missing, ", "))
	}

	// Genesis: every current machine.
	var gm []members.Member
	for _, m := range ms {
		// Mac's call (decided-safer): only Self enters genesis with a signing
		// key. Every other machine is pending, pinned by its encryption-key
		// fingerprints, even if its file already carries a signing block:
		// nothing proves possession before the vault ID exists.
		src := m
		if m.ID == in.Self.ID {
			src = in.Self
		} else {
			c := *m
			c.Signing = nil
			src = &c
		}
		mem, err := memberOf(src)
		if err != nil {
			return "", Changes{}, err
		}
		gm = append(gm, mem)
	}
	root, err := newRoot()
	if err != nil {
		return "", Changes{}, err
	}
	genesis, vaultID, err := members.BuildGenesis(members.Genesis{Layout: in.Layout, Members: gm}, root)
	root.Wipe()
	if err != nil {
		return "", Changes{}, err
	}
	base, err := newSignedFor(first, map[string][]byte{members.GenesisFile: genesis}, vaultID)
	if err != nil {
		return "", Changes{}, err
	}
	by := in.By

	ch.Writes = append(markerWrites(first),
		SignedWrite{Path: filepath.Join(base.Root, members.Dir, members.GenesisFile), Data: genesis})
	raw, err := members.MarshalMachine(in.Self)
	if err != nil {
		return "", Changes{}, err
	}
	machine, err := members.SignMachineFile(raw, in.Self.ID, by.Key, vaultID)
	if err != nil {
		return "", Changes{}, err
	}
	if _, err := base.verifyMachine(in.Self.ID, machine); err != nil {
		return "", Changes{}, err
	}
	ch.Writes = append(ch.Writes, SignedWrite{Path: filepath.Join(first.MachinesDir, in.Self.ID+".json"), Data: machine})
	policy, err := buildPolicy(vaultID, by)
	if err != nil {
		return "", Changes{}, err
	}
	ch.Writes = append(ch.Writes, SignedWrite{Path: filepath.Join(base.Root, model.PolicyFileName), Data: policy})

	pendingOf := map[Vault]map[string][]Removal{}
	for _, v := range in.Projects {
		p, err := v.RotationPending()
		if err != nil {
			return "", Changes{}, err
		}
		pendingOf[v] = p
	}
	for _, j := range jobs {
		s := base
		if in.Layout == members.LayoutOrg {
			s = base.forProject(j.v.Project)
		}
		w, err := s.convertEnv(j.env, j.mk, j.holders, byID, pendingOf[j.v][j.env], by)
		if err != nil {
			return "", Changes{}, fmt.Errorf("opt-in %s: %w", s.Label(j.env), err)
		}
		ch.Writes = append(ch.Writes, w...)
	}
	for _, v := range in.Projects {
		for _, old := range []string{v.KeyInfoPath(), v.PendingPath()} {
			if exists(old) {
				ch.Writes = append(ch.Writes, SignedWrite{Path: old, Remove: true})
			}
		}
	}
	return vaultID, ch, nil
}

// convertEnv signs one environment of an opting-in vault: keyinfo, secrets
// (re-encrypted), wraps for the holders, rotation-pending.
func (s *Signed) convertEnv(env string, mk []byte, holders []string, byID map[string]*types.MachineInfo, pending []Removal, by Signer) ([]SignedWrite, error) {
	kiLP := s.prefix() + model.KeyInfoDir + "/" + env + ".json"
	ki, err := BuildKeyInfo(s.Project, env, mk, nil, nil, by, s.VaultID, kiLP)
	if err != nil {
		return nil, err
	}
	info, _, err := s.verifyKeyInfo(env, ki)
	if err != nil {
		return nil, err
	}
	pub, _ := members.PublicFrom(info.EnvPublic)
	es := &EnvState{Label: s.Label(env), KeyID: info.KeyID, Public: pub, Older: map[string]sign.PublicKey{}, Info: info}
	out := []SignedWrite{{Path: s.keyInfoPath(env), Data: ki}}

	secrets, err := listFiles(filepath.Join(s.SecretsDir, env), secretSuffix)
	if err != nil {
		return nil, err
	}
	for _, path := range secrets {
		key := strings.TrimSuffix(filepath.Base(path), secretSuffix)
		old, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		value, err := openSecretV2(old, mk)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", key, err)
		}
		data, err := s.sealSigned(env, key, value, mk, es, by)
		if err != nil {
			return nil, err
		}
		out = append(out, SignedWrite{Path: path, Data: data})
	}
	for _, id := range holders {
		m := byID[id]
		if err := s.CheckWrappable(m); err != nil {
			return nil, err
		}
		data, err := s.wrapV3(m, env, mk, es, by)
		if err != nil {
			return nil, err
		}
		out = append(out, SignedWrite{Path: s.wrapPath(env, id), Data: data})
	}
	if len(pending) > 0 {
		var entries []model.PendingEntry
		for _, r := range pending {
			entries = append(entries, model.PendingEntry{MachineID: r.MachineID, RemovedAt: r.RemovedAt, RemovedBy: r.RemovedBy})
		}
		data, err := s.buildPending(env, mk, by, entries)
		if err != nil {
			return nil, err
		}
		if _, err := s.verifyPending(env, data, es); err != nil {
			return nil, err
		}
		out = append(out, SignedWrite{Path: s.pendingPath(env), Data: data})
	}
	return out, nil
}
