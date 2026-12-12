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
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

func notMemberErr(id string) error {
	return members.Unverified("signed vault: machine %s is not a member: ask a member to grant it (the first grant vouches for it)", id)
}

func (s *Signed) removedMachineErr(id string) error {
	return members.Unverified("signed vault: machine %s was removed (removal %s): re-admit it to grant it again", id, members.H12(firstOr(s.State.Outstanding(id))))
}

// Unwrap verifies wrapped_keys/<env>/<machineID>.json (a member and the
// environment key), opens it with the machine's keys and checks that the
// recovered key's ID equals the wrap's key_id and the environment's current
// key ID. A wrap of an older key gives ErrStaleKey.
func (s *Signed) Unwrap(env, machineID string, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	if ck == nil || pq == nil {
		return nil, errors.New("unwrap: a signed vault needs the machine's classical and pq keys")
	}
	if err := checkName("environment", env); err != nil {
		return nil, err
	}
	es, err := s.EnvState(env)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(s.wrapPath(env, machineID))
	if err != nil {
		return nil, err
	}
	w, err := s.verifyWrap(env, machineID, data, es)
	if err != nil {
		return nil, err
	}
	lp := s.wrapLogical(env, machineID)
	if w.KeyID != es.KeyID {
		return nil, members.Errorf([]error{ErrStaleKey, ErrUnverified}, "signed vault: %s: wrap holds an older key", lp)
	}
	return s.openWrap(env, machineID, w, ck, pq)
}

// openWrap unwraps a verified wrap and checks the key against its key_id.
func (s *Signed) openWrap(env, machineID string, w *model.WrappedKeyV2, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	sealed, err := sealedFrom(w)
	if err != nil {
		return nil, err
	}
	mk, err := hybrid.Unwrap(sealed, hybrid.Context{MachineID: machineID, Project: s.Project, Environment: env}, ck, pq)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap key: %w", err)
	}
	id, err := sign.MasterKeyID(mk)
	if err != nil || id != w.KeyID {
		clear(mk)
		return nil, members.Unverified("signed vault: %s: wrap does not hold the key it names", s.wrapLogical(env, machineID))
	}
	return mk, nil
}

// readMachine reads machines/<id>.json.
func (s *Signed) readMachine(id string) ([]byte, error) {
	if err := checkName("machine", id); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.MachinesDir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("machine '%s' not found in vault", id)
	}
	return data, err
}

// CheckTarget checks a machine before a master key is wrapped for it
// (grant, rewrap, rotate; spec 6): it is a member (or a pending member) whose
// machine file verifies (self-signed by its member key; a pending member's
// keys equal the fingerprints genesis pinned), its classical key is the
// member entry's and the trust store's, its pq key is the member entry's,
// one it replaced (pq.replaces) or the one the trust store learnt; and the
// vault policy accepts it (CheckWrappable).
func (s *Signed) CheckTarget(machineID string) (*types.MachineInfo, error) {
	switch s.State.StatusOf(machineID) {
	case members.StatusMember, members.StatusPending:
	case members.StatusRemoved:
		return nil, s.removedMachineErr(machineID)
	default:
		return nil, notMemberErr(machineID)
	}
	data, err := s.readMachine(machineID)
	if err != nil {
		return nil, err
	}
	m, err := s.verifyMachine(machineID, data)
	if err != nil {
		return nil, err
	}
	if err := s.checkTargetKeys(m, s.State.Machines[machineID].Member); err != nil {
		return nil, err
	}
	if err := s.CheckWrappable(m); err != nil {
		return nil, err
	}
	return m, nil
}

// checkTargetKeys compares m's actual keys with its member entry and the
// trust store.
func (s *Signed) checkTargetKeys(m *types.MachineInfo, e members.Member) error {
	cfp, pqfp, err := members.KeyFingerprints(m)
	if err != nil {
		return err
	}
	k, known := s.Trust.Machines[m.ID]
	pqOK := pqfp == e.PQFP || m.PQ.ReplacesKey(e.PQFP) || (known && k.PQFP == pqfp)
	if cfp != e.PublicKeyFP || !pqOK || (known && k.PublicKeyFP != "" && k.PublicKeyFP != cfp) {
		return members.Unverified("signed vault: machine %s: its machine file's keys are not the keys it was vouched with", m.ID)
	}
	return nil
}

// wrapV3 wraps mk for m (version 3, key_id) and signs it as by and the
// environment key; the result is verified against es before it is returned.
func (s *Signed) wrapV3(m *types.MachineInfo, env string, mk []byte, es *EnvState, by Signer) ([]byte, error) {
	envKey, keyID, err := envKeys(mk)
	if err != nil {
		return nil, err
	}
	defer envKey.Wipe()
	if keyID != es.KeyID {
		return nil, fmt.Errorf("signed vault: the master key is not %s's current key (%s, current %s)", es.Label, id8(keyID), id8(es.KeyID))
	}
	der, err := members.ClassicalDER(m)
	if err != nil {
		return nil, err
	}
	ek, err := members.PQPublic(m)
	if err != nil {
		return nil, err
	}
	sealed, err := hybrid.Wrap(hybrid.Recipient{KeyType: members.KeyType(m), ClassicalPub: der, PQPub: ek},
		hybrid.Context{MachineID: m.ID, Project: s.Project, Environment: env}, mk)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap key for %s: %w", m.ID, err)
	}
	b64 := base64.StdEncoding.EncodeToString
	raw, err := json.Marshal(&model.WrappedKeyV2{
		Version:    3,
		Scheme:     model.SchemeV2,
		MachineID:  m.ID,
		Classical:  model.AlgCT{Alg: sealed.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(sealed.ClassicalCT)},
		PQ:         model.AlgCT{Alg: sealed.PQAlg, PublicKeyFingerprint: hybrid.Fingerprint(ek), CT: b64(sealed.PQCT)},
		Nonce:      b64(sealed.Nonce),
		WrappedKey: b64(sealed.Ciphertext),
		GrantedBy:  by.MachineID,
		GrantedAt:  time.Now().UTC().Truncate(time.Second),
		KeyID:      keyID,
	})
	if err != nil {
		return nil, err
	}
	data, err := s.signFile(raw, s.wrapLogical(env, m.ID), by, envKey)
	if err != nil {
		return nil, err
	}
	if _, err := s.verifyWrap(env, m.ID, data, es); err != nil {
		return nil, fmt.Errorf("signed vault: refusing to write a wrap that does not verify: %w", err)
	}
	return data, nil
}

// currentWrapFor reports whether a verified wrap of the current key exists
// for m, made for m's current classical and pq keys.
func (s *Signed) currentWrapFor(env string, m *types.MachineInfo, es *EnvState) bool {
	data, err := os.ReadFile(s.wrapPath(env, m.ID))
	if err != nil {
		return false
	}
	w, err := s.verifyWrap(env, m.ID, data, es)
	if err != nil || w.KeyID != es.KeyID {
		return false
	}
	cfp, pqfp, err := members.KeyFingerprints(m)
	return err == nil && w.Classical.PublicKeyFingerprint == cfp && w.PQ.PublicKeyFingerprint == pqfp
}

// vouchFor builds a vouch record for a machine with a valid self-signed
// machine file that is not a member yet (spec 4: the first grant writes the
// vouch). approved is the v2 machine code the member confirmed on the device
// (review 25.4 A2): it must be the code of the machine file read here, the
// one the vouch pins.
func (s *Signed) vouchFor(id string, by Signer, approved string) (SignedWrite, *types.MachineInfo, error) {
	if s.State.HasConflict(id) {
		return SignedWrite{}, nil, notMemberErr(id)
	}
	if len(s.State.Outstanding(id)) > 0 {
		return SignedWrite{}, nil, s.removedMachineErr(id)
	}
	data, err := s.readMachine(id)
	if err != nil {
		return SignedWrite{}, nil, err
	}
	m, pub, err := members.VerifyMachineFile(data, id, s.VaultID)
	if err != nil {
		return SignedWrite{}, nil, err
	}
	if err := CheckApproved(m, approved); err != nil {
		return SignedWrite{}, nil, err
	}
	if err := s.Trust.CheckKnown(id, pub.Fingerprint()); err != nil {
		return SignedWrite{}, nil, err
	}
	sp := members.PublicOf(pub)
	mem := members.Member{MachineID: id, Signing: &sp, PublicKeyFP: m.Fingerprint, PQFP: m.PQ.Fingerprint}
	if e := s.State.Machines[id]; e != nil && s.State.StatusOf(id) == members.StatusPending {
		// A pending member's vouch must carry the fingerprints genesis pinned.
		if e.Member.PublicKeyFP != mem.PublicKeyFP || e.Member.PQFP != mem.PQFP {
			return SignedWrite{}, nil, members.Unverified("signed vault: %s: keys differ from the keys the vault pinned for %s", members.MachinePath(id), id)
		}
	}
	w, err := s.buildRecord(&members.Vouch{Member: mem}, by)
	if err != nil {
		return SignedWrite{}, nil, err
	}
	return w, m, nil
}

// buildRecord signs a membership record as by and checks the signature.
func (s *Signed) buildRecord(rec any, by Signer) (SignedWrite, error) {
	name, data, err := members.BuildRecord(rec, s.VaultID, by.MachineID, by.Key)
	if err != nil {
		return SignedWrite{}, err
	}
	if _, err := members.ParseRecord(name, data); err != nil {
		return SignedWrite{}, err
	}
	sigs, err := signedfile.RecordSigs(data)
	if err != nil || len(sigs) != 1 {
		return SignedWrite{}, errors.New("signed vault: record signature missing")
	}
	if err := signedfile.VerifyRecordSig(data, sigs[0], s.VaultID, members.RecordPath(name), by.Key.Public()); err != nil {
		return SignedWrite{}, err
	}
	return SignedWrite{Path: filepath.Join(s.Root, members.Dir, name), Data: data}, nil
}

// Grant gives machineID access to env: a machine that is not a member yet
// but has a valid self-signed machine file (and no outstanding removal) is
// vouched first (spec 4: the first grant writes the vouch); then the
// version-3 wrap, signed by by and the environment key. A current wrap is
// not rewritten. Nothing is written by Grant itself: Apply the writes.
// approved is the machine code (v2) the member confirmed on the device; it
// is needed only when the grant vouches (CheckApproved) and must match the
// machine file Grant reads.
func (s *Signed) Grant(env, machineID string, mk []byte, by Signer, approved ...string) (writes []SignedWrite, vouched bool, err error) {
	if err := s.checkBy(by); err != nil {
		return nil, false, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return nil, false, err
	}
	var m *types.MachineInfo
	switch s.State.StatusOf(machineID) {
	case members.StatusMember:
		if m, err = s.CheckTarget(machineID); err != nil {
			return nil, false, err
		}
	case members.StatusPending:
		if m, err = s.CheckTarget(machineID); err != nil {
			return nil, false, err
		}
		// Q5: a pending member keeps the environments it holds; any other
		// environment is granted only together with its vouch (needs the
		// confirmed machine code).
		held, err := s.holdsWrap(env, machineID, es)
		if err != nil {
			return nil, false, err
		}
		if !held {
			w, vm, err := s.vouchFor(machineID, by, firstOf(approved))
			if err != nil {
				return nil, false, err
			}
			writes, vouched, m = append(writes, w), true, vm
		}
	case members.StatusRemoved:
		return nil, false, s.removedMachineErr(machineID)
	default:
		w, vm, err := s.vouchFor(machineID, by, firstOf(approved))
		if err != nil {
			return nil, false, err
		}
		if err := s.CheckWrappable(vm); err != nil {
			return nil, false, err
		}
		writes, vouched, m = append(writes, w), true, vm
	}
	if s.currentWrapFor(env, m, es) {
		return writes, vouched, nil
	}
	data, err := s.wrapV3(m, env, mk, es, by)
	if err != nil {
		return nil, false, err
	}
	return append(writes, SignedWrite{Path: s.wrapPath(env, m.ID), Data: data}), vouched, nil
}

// signedHolders lists the machine IDs with a verified wrap file in env
// (sorted) and the IDs whose wrap file does not verify.
func (s *Signed) signedHolders(env string, es *EnvState) (holders, unverified []string, err error) {
	dir := filepath.Join(s.WrappedKeysDir, env)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || id == "" || strings.HasSuffix(e.Name(), rotateTmpSuffix) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		if _, err := s.verifyWrap(env, id, data, es); err != nil {
			unverified = append(unverified, id)
			continue
		}
		holders = append(holders, id)
	}
	sort.Strings(holders)
	sort.Strings(unverified)
	return holders, unverified, nil
}

// RewrapExisting wraps mk again for every member or pending member with a
// verified wrap in env and for by itself, after CheckTarget for all of them
// (all or nothing). Wraps of removed machines and non-members are left alone.
func (s *Signed) RewrapExisting(env string, mk []byte, by Signer) ([]SignedWrite, error) {
	if err := s.checkBy(by); err != nil {
		return nil, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return nil, err
	}
	all, _, err := s.signedHolders(env, es)
	if err != nil {
		return nil, err
	}
	// Only members and pending members are wrapped for again: a removed
	// machine's or a non-member's leftover wrap is left alone (as in
	// rotation, review 25.4 A4); a rotation is what takes the key away.
	var holders []string
	for _, id := range all {
		if st := s.State.StatusOf(id); st == members.StatusMember || st == members.StatusPending {
			holders = append(holders, id)
		}
	}
	targets, err := s.checkTargets(append(holders, by.MachineID))
	if err != nil {
		return nil, err
	}
	var out []SignedWrite
	for _, m := range targets {
		data, err := s.wrapV3(m, env, mk, es, by)
		if err != nil {
			return nil, err
		}
		out = append(out, SignedWrite{Path: s.wrapPath(env, m.ID), Data: data})
	}
	return out, nil
}

// checkTargets runs CheckTarget for every ID (deduplicated, sorted) and
// joins the refusals.
func (s *Signed) checkTargets(ids []string) ([]*types.MachineInfo, error) {
	seen := map[string]bool{}
	var uniq []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	sort.Strings(uniq)
	var out []*types.MachineInfo
	var errs []error
	for _, id := range uniq {
		m, err := s.CheckTarget(id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, m)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func envRecreatedErr(label string) error {
	return members.Errorf([]error{ErrEnvFork, ErrUnverified},
		"signed vault: environment %s already exists on this machine with another key; refusing a re-created environment", label)
}

// CreateEnv creates environment env with master key mk: keyinfo/<env>.json
// (signed by by and the new environment key) and wraps for by and machines
// (all checked with CheckTarget first). An environment that exists in the
// vault or that this machine's trust store knows is refused (ErrEnvFork).
func (s *Signed) CreateEnv(env string, mk []byte, by Signer, machines []string) ([]SignedWrite, error) {
	if err := checkName("environment", env); err != nil {
		return nil, err
	}
	if err := s.checkBy(by); err != nil {
		return nil, err
	}
	label := s.Label(env)
	if exists(s.keyInfoPath(env)) || s.Trust.KnowsEnv(label) {
		return nil, envRecreatedErr(label)
	}
	// Q5 (user ruling 2026-12-11): a new environment is for members only; a
	// pending member gets it through a grant, which vouches it first.
	for _, id := range machines {
		if s.State.StatusOf(id) == members.StatusPending {
			return nil, pendingNewEnvErr(id)
		}
	}
	targets, err := s.checkTargets(append(append([]string{}, machines...), by.MachineID))
	if err != nil {
		return nil, err
	}
	ki, err := BuildKeyInfo(s.Project, env, mk, nil, nil, by, s.VaultID, s.prefix()+model.KeyInfoDir+"/"+env+".json")
	if err != nil {
		return nil, err
	}
	info, _, err := s.verifyKeyInfo(env, ki)
	if err != nil {
		return nil, err
	}
	pub, _ := members.PublicFrom(info.EnvPublic)
	es := &EnvState{Label: label, KeyID: info.KeyID, Public: pub, Older: map[string]sign.PublicKey{}, Info: info}
	out := []SignedWrite{{Path: s.keyInfoPath(env), Data: ki}}
	for _, m := range targets {
		data, err := s.wrapV3(m, env, mk, es, by)
		if err != nil {
			return nil, err
		}
		out = append(out, SignedWrite{Path: s.wrapPath(env, m.ID), Data: data})
	}
	return out, nil
}

func pendingNewEnvErr(id string) error {
	return fmt.Errorf("signed vault: machine %s is pending: it gets new environments only after a member vouches for it (pqvolt machine grant %s, comparing its machine code)", id, id)
}

// holdsWrap reports whether machineID has a verified wrap in env (any key of
// the environment's history counts: rotations re-wrap for it).
func (s *Signed) holdsWrap(env, machineID string, es *EnvState) (bool, error) {
	holders, _, err := s.signedHolders(env, es)
	if err != nil {
		return false, err
	}
	for _, h := range holders {
		if h == machineID {
			return true, nil
		}
	}
	return false, nil
}

func firstOf(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

// ErrApproval matches the errors of CheckApproved.
var ErrApproval = errors.New("machine code not confirmed")

// CheckApproved refuses unless approved (any form hybrid.ParseMachineCode
// accepts) is m's v2 machine code (MachineCodeV2: its encryption keys and
// its signing key). A vouch or re-admission pins m's signing key, so the
// member must have compared exactly this code on the device (review 25.4
// A2, C-M2).
func CheckApproved(m *types.MachineInfo, approved string) error {
	code, err := MachineCodeV2(m)
	if err != nil {
		return members.Errorf([]error{ErrApproval, members.ErrUnverified}, "signed vault: machine %s has no machine code: %v", m.ID, err)
	}
	if approved == "" {
		return members.Errorf([]error{ErrApproval}, "signed vault: vouching for %s pins its signing key: confirm its machine code %s on that device first (pqvolt machine show, or the app's own machine QR)", m.ID, code)
	}
	want, err := hybrid.ParseMachineCode(approved)
	if err != nil {
		return members.Errorf([]error{ErrApproval}, "signed vault: %v", err)
	}
	if want != code {
		return members.Errorf([]error{ErrApproval, members.ErrUnverified}, "signed vault: the machine file of %s has machine code %s, not the confirmed %s: nothing was vouched (the file is not the device you checked, or it changed)", m.ID, code, want)
	}
	return nil
}
