package vaultops

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/types"
)

// initRootHook lets tests capture the throwaway root key (it must be wiped
// when InitSigned returns).
var initRootHook func(*sign.PrivateKey)

// newRoot creates the throwaway root key of a new genesis; the caller wipes
// it (and the seed is cleared here).
func newRoot() (*sign.PrivateKey, error) {
	seed, err := sign.GenerateSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if initRootHook != nil {
		initRootHook(k)
	}
	return k, nil
}

// memberOf builds the genesis/vouch member entry of a machine with a signing
// block, fingerprints taken from its actual keys.
func memberOf(m *types.MachineInfo) (members.Member, error) {
	cfp, pqfp, err := members.KeyFingerprints(m)
	if err != nil {
		return members.Member{}, err
	}
	if cfp != m.Fingerprint || pqfp != m.PQ.Fingerprint {
		return members.Member{}, fmt.Errorf("signed vault: machine %s: fingerprint fields do not match its keys", m.ID)
	}
	mem := members.Member{MachineID: m.ID, PublicKeyFP: cfp, PQFP: pqfp}
	if m.Signing != nil {
		pub, err := members.PublicFrom(m.Signing.Public)
		if err != nil {
			return members.Member{}, err
		}
		if pub.Fingerprint() != m.Signing.Fingerprint {
			return members.Member{}, fmt.Errorf("signed vault: machine %s: signing fingerprint does not match its key", m.ID)
		}
		sp := m.Signing.Public
		mem.Signing = &sp
	}
	return mem, nil
}

// checkSelf: by signs for first, whose signing block is by's key.
func checkSelf(first *types.MachineInfo, by Signer) error {
	if first == nil || first.Signing == nil || first.PQ == nil {
		return errors.New("signed vault: the first machine needs a pq key and a signing block (members.NewSigningInfo)")
	}
	if by.Key == nil || by.MachineID != first.ID {
		return errors.New("signed vault: the signer must be the first machine")
	}
	if members.PublicOf(by.Key.Public()) != first.Signing.Public {
		return errors.New("signed vault: the signing key is not the machine's published signing key")
	}
	return nil
}

func checkLayout(v Vault, layout string) error {
	switch layout {
	case members.LayoutProject:
		if v.Project != "" {
			return fmt.Errorf("signed vault: a project vault has no project name (got %q)", v.Project)
		}
	case members.LayoutOrg:
		if v.Project == "" {
			return errors.New("signed vault: an org vault needs a project")
		}
		if reservedProjects[v.Project] {
			return fmt.Errorf("invalid project %q", v.Project)
		}
	default:
		return fmt.Errorf("signed vault: invalid layout %q", layout)
	}
	return nil
}

// newSignedFor is a Signed over in-memory membership (genesis being
// written), used to verify a writer's output before it is returned.
func newSignedFor(v Vault, files map[string][]byte, vaultID string) (*Signed, error) {
	st, err := members.ResolveFiles(files, vaultID, nil)
	if err != nil {
		return nil, err
	}
	tr := trust.New("")
	if err := tr.Pin(vaultID); err != nil {
		return nil, err
	}
	return &Signed{Vault: v, Root: v.machinesParent(), VaultID: vaultID, Trust: tr, State: st, keyProblems: map[string]error{}}, nil
}

// markerWrites are both fail-closed markers of v.
func markerWrites(v Vault) []SignedWrite {
	project := isProjectVault(v.MachinesDir)
	return []SignedWrite{
		{Path: filepath.Join(v.MachinesDir, model.MarkerFileName), Data: model.MarkerContent(project)},
		{Path: filepath.Join(v.MachinesDir, model.SignedMarkerFileName), Data: model.SignedMarkerContent(project)},
	}
}

// InitSigned creates a signed vault (spec 1): a throwaway root key signs the
// genesis with first as the only member, then the root key is wiped (never
// stored). It returns the vault ID and the writes: both markers,
// members/genesis.json, first's self-signed machine file and policy.json
// ({"min_scheme":"hybrid","signed":true}, signed by first). first.Signing
// is set by the caller (members.NewSigningInfo); by is first's signer. A
// vault that already has machines or a genesis is refused.
func InitSigned(v Vault, layout string, first *types.MachineInfo, by Signer) (vaultID string, ch Changes, err error) {
	if err := checkLayout(v, layout); err != nil {
		return "", Changes{}, err
	}
	if err := checkSelf(first, by); err != nil {
		return "", Changes{}, err
	}
	ms, err := v.ListMachines()
	if err != nil {
		return "", Changes{}, err
	}
	if len(ms) > 0 || IsSigned(v) || exists(filepath.Join(v.machinesParent(), members.Dir)) {
		return "", Changes{}, errors.New("init: vault already has machines; use 'pqvolt vault policy --signed' to switch it")
	}
	mem, err := memberOf(first)
	if err != nil {
		return "", Changes{}, err
	}
	root, err := newRoot()
	if err != nil {
		return "", Changes{}, err
	}
	genesis, vaultID, err := members.BuildGenesis(members.Genesis{Layout: layout, Members: []members.Member{mem}}, root)
	root.Wipe()
	if err != nil {
		return "", Changes{}, err
	}
	s, err := newSignedFor(v, map[string][]byte{members.GenesisFile: genesis}, vaultID)
	if err != nil {
		return "", Changes{}, err
	}
	raw, err := members.MarshalMachine(first)
	if err != nil {
		return "", Changes{}, err
	}
	machine, err := members.SignMachineFile(raw, first.ID, by.Key, vaultID)
	if err != nil {
		return "", Changes{}, err
	}
	if _, err := s.verifyMachine(first.ID, machine); err != nil {
		return "", Changes{}, err
	}
	policy, err := buildPolicy(vaultID, by)
	if err != nil {
		return "", Changes{}, err
	}
	if _, err := s.verifyPolicy(policy); err != nil {
		return "", Changes{}, err
	}
	ch.Writes = append(markerWrites(v),
		SignedWrite{Path: filepath.Join(s.Root, members.Dir, members.GenesisFile), Data: genesis},
		SignedWrite{Path: filepath.Join(v.MachinesDir, first.ID+".json"), Data: machine},
		SignedWrite{Path: filepath.Join(s.Root, model.PolicyFileName), Data: policy},
	)
	return vaultID, ch, nil
}
