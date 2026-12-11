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
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

// projects lists the vault's projects: "" for a project vault; the
// directories of an org vault that hold signed-vault project files.
func (s *Signed) projects() ([]string, error) {
	if s.State.Layout != members.LayoutOrg {
		return []string{""}, nil
	}
	entries, err := os.ReadDir(s.Root)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || reservedProjects[name] {
			continue
		}
		for _, sub := range []string{"wrapped_keys", "secrets", model.KeyInfoDir, model.PendingDir} {
			if exists(filepath.Join(s.Root, name, sub)) {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Signed) project(name string) *Signed {
	if s.State.Layout != members.LayoutOrg {
		return s
	}
	return s.forProject(name)
}

// listFiles lists dir's files (not directories) whose names have suffix,
// sorted; a missing directory gives none.
func listFiles(dir, suffix string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, suffix) || strings.HasSuffix(n, rotateTmpSuffix) || strings.HasSuffix(n, rotateOldSuffix) {
			continue
		}
		out = append(out, filepath.Join(dir, n))
	}
	sort.Strings(out)
	return out, nil
}

func listDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// allFiles lists every file a signed vault holds (absolute paths): machines/,
// members/, policy.json and, per project, wrapped_keys/<env>/, secrets/<env>/
// (*.enc.json only: other files there are not secrets, as in unsigned
// vaults), keyinfo/ and rotation-pending/.
func (s *Signed) allFiles() ([]string, error) {
	var out []string
	add := func(dir, suffix string) error {
		fs, err := listFiles(dir, suffix)
		out = append(out, fs...)
		return err
	}
	if err := add(s.MachinesDir, ""); err != nil {
		return nil, err
	}
	if err := add(filepath.Join(s.Root, members.Dir), ""); err != nil {
		return nil, err
	}
	if exists(filepath.Join(s.Root, model.PolicyFileName)) {
		out = append(out, filepath.Join(s.Root, model.PolicyFileName))
	}
	projects, err := s.projects()
	if err != nil {
		return nil, err
	}
	for _, name := range projects {
		p := s.project(name)
		for _, base := range []struct{ dir, suffix string }{{p.WrappedKeysDir, ".json"}, {p.SecretsDir, secretSuffix}} {
			envs, err := listDirs(base.dir)
			if err != nil {
				return nil, err
			}
			for _, env := range envs {
				if err := add(filepath.Join(base.dir, env), base.suffix); err != nil {
					return nil, err
				}
			}
		}
		if err := add(filepath.Join(p.projectDir(), model.KeyInfoDir), ""); err != nil {
			return nil, err
		}
		if err := add(filepath.Join(p.projectDir(), model.PendingDir), ""); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// accessOf lists the labels of the environments where id has a wrap file.
func (s *Signed) accessOf(id string) ([]string, error) {
	projects, err := s.projects()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range projects {
		p := s.project(name)
		envs, err := listDirs(p.WrappedKeysDir)
		if err != nil {
			return nil, err
		}
		for _, env := range envs {
			if exists(p.wrapPath(env, id)) {
				out = append(out, p.Label(env))
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// signedBy lists the files of the vault signed (member signature or record
// signature) by machine id that are valid now, as keep entries.
func (s *Signed) signedBy(id string) ([]members.Kept, error) {
	files, err := s.allFiles()
	if err != nil {
		return nil, err
	}
	var out []members.Kept
	for _, abs := range files {
		lp, err := s.LogicalPath(abs)
		if err != nil || strings.HasPrefix(lp, "machines/") || lp == members.GenesisPath {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		mine := false
		if strings.HasPrefix(lp, members.Dir+"/") {
			if _, ok := s.State.Accepted[lp]; ok {
				sigs, _ := signedfile.RecordSigs(data)
				for _, sg := range sigs {
					mine = mine || sg.Signer == id
				}
			}
		} else {
			mine = members.SigSigner(data) == id && s.verifyData(lp, data) == nil
		}
		if !mine {
			continue
		}
		fh, err := signedfile.FileHash(data)
		if err != nil {
			return nil, err
		}
		out = append(out, members.Kept{Path: lp, Hash: fh})
	}
	return out, nil
}

// PrepareRemoval builds the removal record of machineID (spec 4): access
// lists the environments it had a wrap for, keep every file it signed that is
// valid now (all projects; public keys only). Any member may remove any
// member; removing oneself needs another member to remain.
func (s *Signed) PrepareRemoval(machineID string, by Signer) (SignedWrite, error) {
	if err := s.checkBy(by); err != nil {
		return SignedWrite{}, err
	}
	switch s.State.StatusOf(machineID) {
	case members.StatusMember, members.StatusPending:
	case members.StatusRemoved:
		return SignedWrite{}, fmt.Errorf("signed vault: machine %s is already removed", machineID)
	default:
		return SignedWrite{}, notMemberErr(machineID)
	}
	if machineID == by.MachineID {
		others := 0
		for id := range s.State.Machines {
			if id != machineID && s.State.StatusOf(id) == members.StatusMember {
				others++
			}
		}
		if others == 0 {
			return SignedWrite{}, fmt.Errorf("signed vault: machine %s is the last member and cannot remove itself", machineID)
		}
	}
	access, err := s.accessOf(machineID)
	if err != nil {
		return SignedWrite{}, err
	}
	keep, err := s.signedBy(machineID)
	if err != nil {
		return SignedWrite{}, err
	}
	return s.buildRecord(&members.Removal{Member: s.State.Machines[machineID].Member, Access: access, Keep: keep}, by)
}

// PrepareReadmit re-admits a removed machine ID with the keys of its current
// self-signed machine file (m names it; its signing key must match the
// file): one readmit record per outstanding removal, each referencing that
// removal's hash. approved is the machine code (v2) the member confirmed on
// the device; it must be the code of the machine file (CheckApproved).
func (s *Signed) PrepareReadmit(m *types.MachineInfo, by Signer, approved string) ([]SignedWrite, error) {
	if m == nil || m.ID == "" {
		return nil, errors.New("signed vault: readmit: machine without id")
	}
	if err := s.checkBy(by); err != nil {
		return nil, err
	}
	outstanding := s.State.Outstanding(m.ID)
	if len(outstanding) == 0 {
		return nil, fmt.Errorf("signed vault: machine %s was not removed: grant it normally", m.ID)
	}
	data, err := s.readMachine(m.ID)
	if err != nil {
		return nil, err
	}
	disk, pub, err := members.VerifyMachineFile(data, m.ID, s.VaultID)
	if err != nil {
		return nil, err
	}
	if m.Signing != nil && m.Signing.Public != disk.Signing.Public {
		return nil, fmt.Errorf("signed vault: machine %s: the given keys are not the ones in its machine file", m.ID)
	}
	if err := CheckApproved(disk, approved); err != nil {
		return nil, err
	}
	sp := members.PublicOf(pub)
	mem := members.Member{MachineID: m.ID, Signing: &sp, PublicKeyFP: disk.Fingerprint, PQFP: disk.PQ.Fingerprint}
	var out []SignedWrite
	for _, h := range outstanding {
		w, err := s.buildRecord(&members.Readmit{Member: mem, Removal: h}, by)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

// PrepareVouch vouches explicitly for a machine with a valid self-signed
// machine file: a pending member (opt-in; the vouch carries the
// fingerprints genesis pinned) or a machine that is not a member yet.
// approved is the machine code (v2) the member confirmed on the device
// (CheckApproved against the machine file read here).
func (s *Signed) PrepareVouch(id string, by Signer, approved string) (SignedWrite, error) {
	if err := s.checkBy(by); err != nil {
		return SignedWrite{}, err
	}
	switch s.State.StatusOf(id) {
	case members.StatusMember:
		return SignedWrite{}, fmt.Errorf("signed vault: machine %s is already a member", id)
	case members.StatusRemoved:
		return SignedWrite{}, s.removedMachineErr(id)
	}
	w, _, err := s.vouchFor(id, by, approved)
	return w, err
}
