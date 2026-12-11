package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/types"
)

// Signed-vault errors (release 1.0.25.4). Every refusal text starts with
// "signed vault: " so the apps can classify it; all but ErrVaultIDMismatch,
// ErrDowngrade and ErrNotPinned also match ErrUnverified.
var (
	ErrUnverified      = members.ErrUnverified
	ErrKeyChanged      = members.ErrKeyChanged
	ErrEnvFork         = members.ErrEnvFork
	ErrStaleKey        = members.ErrStaleKey
	ErrVaultIDMismatch = members.ErrVaultIDMismatch
	ErrDowngrade       = members.ErrDowngrade
	ErrNotPinned       = members.ErrNotPinned
)

// Signer is the machine signing a change: its ID and its signing key
// (members.OpenSigningSeed). The caller wipes the key.
type Signer struct {
	MachineID string
	Key       *sign.PrivateKey
}

// SignedWrite is one file a signed-vault writer returns: new content for
// Path, or Remove. vaultops.Apply writes them (Changes.Writes).
type SignedWrite struct {
	Path   string
	Data   []byte
	Remove bool
}

// IsSigned reports whether v is a signed vault: members/genesis.json or the
// signed marker exists. Either alone counts, so deleting the marker does not
// turn a signed vault unsigned.
func IsSigned(v Vault) bool {
	return exists(filepath.Join(v.machinesParent(), members.Dir, members.GenesisFile)) ||
		exists(filepath.Join(v.MachinesDir, model.SignedMarkerFileName))
}

// GenesisVaultID is the vault ID named by v's genesis record when it is
// there and its root signature verifies; "" otherwise. It pins nothing: the
// trust store uses it to move a pin made under an older location key
// (trust.LoadMigrating).
func GenesisVaultID(v Vault) string {
	data, err := os.ReadFile(filepath.Join(v.machinesParent(), members.Dir, members.GenesisFile))
	if err != nil {
		return ""
	}
	rec, err := members.ParseRecord(members.GenesisFile, data)
	if err != nil {
		return ""
	}
	pub, err := members.PublicFrom(rec.(*members.Genesis).Root)
	if err != nil {
		return ""
	}
	id := sign.VaultID(pub)
	if _, err := signedfile.Verify(data, signedfile.RoleRoot, id, members.GenesisPath, pub); err != nil {
		return ""
	}
	return id
}

// Signed is a signed vault opened for one project (org vault) or the project
// vault: the vault paths, the content root (filepath.Dir(MachinesDir)), the
// vault ID, this machine's trust store and the resolved membership. Every
// signed-vault reader and writer goes through it.
type Signed struct {
	Vault
	Root, VaultID string
	Trust         *trust.Store
	State         *members.State

	// keyProblems are machine IDs whose signing key changed against the
	// trust store (ErrKeyChanged): their signatures are refused.
	keyProblems map[string]error
}

// NotPinnedError is returned by OpenSigned when this machine has not pinned
// the vault ID yet: the caller shows VaultID (and Members) and asks.
type NotPinnedError struct {
	VaultID string
	Members []members.Member
}

func (e *NotPinnedError) Error() string {
	return "signed vault: not trusted yet: confirm vault ID " + sign.ShortVaultID(e.VaultID)
}

// Is matches ErrNotPinned.
func (e *NotPinnedError) Is(target error) bool { return target == ErrNotPinned }

// reservedProjects cannot be project names of a signed org vault.
var reservedProjects = map[string]bool{members.Dir: true, "machines": true}

// OpenSigned opens a signed vault with this machine's trust store: it
// resolves membership (members.Resolve, with the pinned ID and the
// remembered removals) and checks every member's key against the store
// (learnt in memory; Commit saves). An unpinned store gives a
// *NotPinnedError carrying the vault ID and the member list.
func OpenSigned(v Vault, tr *trust.Store) (*Signed, error) {
	if tr == nil {
		return nil, errors.New("signed vault: no trust store")
	}
	root := v.machinesParent()
	if !exists(filepath.Join(root, members.Dir, members.GenesisFile)) {
		if exists(filepath.Join(v.MachinesDir, model.SignedMarkerFileName)) {
			return nil, members.Unverified("signed vault: %s missing", members.GenesisPath)
		}
		return nil, errors.New("signed vault: not a signed vault (no members/genesis.json)")
	}
	st, err := members.Resolve(root, tr.Pinned(), tr.Removals)
	if err != nil {
		return nil, err
	}
	if tr.Pinned() == "" {
		return nil, &NotPinnedError{VaultID: st.VaultID, Members: st.Members()}
	}
	switch st.Layout {
	case members.LayoutProject:
		if v.Project != "" {
			return nil, fmt.Errorf("signed vault: a project vault has no project name (got %q)", v.Project)
		}
	case members.LayoutOrg:
		if v.Project == "" {
			return nil, errors.New("signed vault: an org vault needs a project")
		}
		if reservedProjects[v.Project] {
			return nil, fmt.Errorf("invalid project %q", v.Project)
		}
	}
	s := &Signed{Vault: v, Root: root, VaultID: st.VaultID, Trust: tr, State: st, keyProblems: map[string]error{}}
	if _, err := tr.CheckMachines(st, nil); err != nil {
		for id := range st.Machines {
			if e := tr.CheckKnown(id, st.Machines[id].Member.SigningFP()); e != nil && st.StatusOf(id) == members.StatusMember {
				s.keyProblems[id] = e
			}
		}
	}
	return s, nil
}

// forProject is s for another project of the same org vault.
func (s *Signed) forProject(project string) *Signed {
	if project == s.Project {
		return s
	}
	c := *s
	c.Vault = Vault{
		MachinesDir:    s.MachinesDir,
		WrappedKeysDir: filepath.Join(s.Root, project, "wrapped_keys"),
		SecretsDir:     filepath.Join(s.Root, project, "secrets"),
		Project:        project,
	}
	return &c
}

// projectDir holds secrets/, wrapped_keys/, keyinfo/ and rotation-pending/.
func (s *Signed) projectDir() string { return filepath.Dir(s.SecretsDir) }

// prefix is the logical path prefix of the project's files ("" or "<project>/").
func (s *Signed) prefix() string {
	if s.Project == "" {
		return ""
	}
	return s.Project + "/"
}

// Label is an environment's label: "<project>/<env>", or "<env>" in a
// project vault.
func (s *Signed) Label(env string) string { return s.prefix() + env }

func (s *Signed) keyInfoPath(env string) string {
	return filepath.Join(s.projectDir(), model.KeyInfoDir, env+".json")
}

func (s *Signed) pendingPath(env string) string {
	return filepath.Join(s.projectDir(), model.PendingDir, env+".json")
}

func (s *Signed) secretPath(env, key string) string {
	return filepath.Join(s.SecretsDir, env, key+secretSuffix)
}

// LogicalPath returns abs relative to the content root, "/"-separated.
func (s *Signed) LogicalPath(abs string) (string, error) {
	rel, err := filepath.Rel(s.Root, abs)
	if err != nil {
		return "", fmt.Errorf("signed vault: %s is outside the vault", abs)
	}
	lp := filepath.ToSlash(rel)
	if lp == ".." || strings.HasPrefix(lp, "../") {
		return "", fmt.Errorf("signed vault: %s is outside the vault", abs)
	}
	if err := signedfile.CheckPath(lp); err != nil {
		return "", err
	}
	return lp, nil
}

func (s *Signed) mustLogical(abs string) string {
	lp, err := s.LogicalPath(abs)
	if err != nil {
		return filepath.ToSlash(abs)
	}
	return lp
}

var nameRE = regexp.MustCompile(`^[^/\\\x00-\x1f\x7f]+$`)

// checkName refuses an environment or key name that cannot be a single path
// segment.
func checkName(kind, name string) error {
	if name == "" || name == "." || name == ".." || !nameRE.MatchString(name) {
		return fmt.Errorf("signed vault: invalid %s name %q", kind, name)
	}
	return nil
}

// verifyMemberSig checks the "sig" member of a single-signature file at
// logical path lp: the signer may sign it (members.State.CheckSigner: a
// member, or a removed key whose removal keeps this file), the signature
// verifies, and a current member's key matches the trust store.
func (s *Signed) verifyMemberSig(lp string, data []byte) (string, error) {
	signer := members.SigSigner(data)
	if signer == "" {
		return "", members.Unverified("signed vault: %s: not signed", lp)
	}
	fh, err := signedfile.FileHash(data)
	if err != nil {
		return "", members.Unverified("signed vault: %s: %v", lp, err)
	}
	pub, err := s.State.CheckSigner(signer, lp, fh, func(p sign.PublicKey) error {
		_, err := signedfile.Verify(data, signedfile.RoleMember, s.VaultID, lp, p)
		return err
	})
	if err != nil {
		return "", err
	}
	if cur, ok := s.State.KeyOf(signer); ok && cur.Equal(pub) {
		if e := s.keyProblems[signer]; e != nil {
			return "", e
		}
		if e := s.Trust.CheckKnown(signer, pub.Fingerprint()); e != nil {
			return "", e
		}
	}
	return signer, nil
}

// verifyEnvSig checks the "env_sig" member against an environment key.
func (s *Signed) verifyEnvSig(lp, label string, data []byte, pub sign.PublicKey) error {
	if _, err := signedfile.Verify(data, signedfile.RoleEnv, s.VaultID, lp, pub); err != nil {
		return members.Unverified("signed vault: %s: environment signature missing or wrong for %s", lp, label)
	}
	return nil
}

// checkBy checks that the writing machine is a member with this key.
func (s *Signed) checkBy(by Signer) error {
	if by.Key == nil || by.MachineID == "" {
		return errors.New("signed vault: no signing key")
	}
	switch s.State.StatusOf(by.MachineID) {
	case members.StatusMember:
	case members.StatusPending:
		return members.Unverified("signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", by.MachineID, by.MachineID)
	case members.StatusRemoved:
		return members.Unverified("signed vault: machine %s was removed (removal %s): re-admit it to grant it again", by.MachineID, members.H12(firstOr(s.State.Outstanding(by.MachineID))))
	default:
		return members.Unverified("signed vault: machine %s is not a member: ask a member to grant it (the first grant vouches for it)", by.MachineID)
	}
	cur, _ := s.State.KeyOf(by.MachineID)
	if !cur.Equal(by.Key.Public()) {
		return members.Errorf([]error{ErrKeyChanged, ErrUnverified}, "signed vault: machine %s changed its key without a change signed by its previous key", by.MachineID)
	}
	if e := s.keyProblems[by.MachineID]; e != nil {
		return e
	}
	return s.Trust.CheckKnown(by.MachineID, cur.Fingerprint())
}

func firstOr(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[0]
}

// requireSig refuses a file without a member signature ("not signed"),
// before its content is looked at.
func requireSig(lp string, data []byte) error {
	if members.SigSigner(data) == "" {
		return members.Unverified("signed vault: %s: not signed", lp)
	}
	return nil
}

// decodeContent decodes a signed file's content (signatures excluded)
// strictly into v.
func decodeContent(lp string, data []byte, v any) error {
	c, err := signedfile.Content(data)
	if err != nil {
		return members.Unverified("signed vault: %s: %v", lp, err)
	}
	dec := json.NewDecoder(bytes.NewReader(c))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return members.Unverified("signed vault: %s: %v", lp, err)
	}
	return nil
}

// signFile signs raw as a member (by) and the environment key (envKey).
func (s *Signed) signFile(raw []byte, lp string, by Signer, envKey *sign.PrivateKey) ([]byte, error) {
	out, err := signedfile.Sign(raw, signedfile.RoleMember, s.VaultID, lp, by.MachineID, by.Key)
	if err != nil {
		return nil, err
	}
	if envKey == nil {
		return out, nil
	}
	return signedfile.Sign(out, signedfile.RoleEnv, s.VaultID, lp, "", envKey)
}

func readOptional(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// CheckNotDowngraded refuses a location this machine pinned as a signed
// vault that shows neither a genesis nor the signed marker (ErrDowngrade):
// it must not be treated as unsigned. Callers that know the location run it
// before choosing the unsigned code paths.
func CheckNotDowngraded(v Vault, tr *trust.Store) error {
	if tr == nil || tr.Pinned() == "" || IsSigned(v) {
		return nil
	}
	return members.Errorf([]error{ErrDowngrade},
		"signed vault: %s was trusted as signed vault %s but has no genesis or signed marker; refusing to treat it as unsigned",
		tr.Location, sign.ShortVaultID(tr.Pinned()))
}

// VerifyFile verifies one file of the vault by its logical path (see the
// signed-vault layout): machine files (self-signed, key = member key),
// markers (exact content), membership records (accepted by resolution),
// policy.json (a member), and per project wraps, secrets, keyinfo and
// rotation-pending (a member and the environment key).
func (s *Signed) VerifyFile(abs string) error {
	lp, err := s.LogicalPath(abs)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return err
	}
	return s.verifyData(lp, data)
}

func (s *Signed) unknownFile(lp string) error {
	return members.Unverified("signed vault: %s: not a signed vault file", lp)
}

func (s *Signed) verifyData(lp string, data []byte) error {
	segs := strings.Split(lp, "/")
	switch {
	case len(segs) == 2 && segs[0] == filepath.Base(s.MachinesDir):
		return s.verifyMachineEntry(segs[1], data)
	case len(segs) == 2 && segs[0] == members.Dir:
		return s.verifyRecordFile(lp, segs[1], data)
	case lp == model.PolicyFileName:
		_, err := s.verifyPolicy(data)
		return err
	}
	sub := s
	if s.State.Layout == members.LayoutOrg {
		if len(segs) < 2 || reservedProjects[segs[0]] {
			return s.unknownFile(lp)
		}
		sub, segs = s.forProject(segs[0]), segs[1:]
	}
	switch {
	case len(segs) == 3 && segs[0] == "wrapped_keys" && strings.HasSuffix(segs[2], ".json"):
		env, id := segs[1], strings.TrimSuffix(segs[2], ".json")
		es, err := sub.EnvState(env)
		if err != nil {
			return err
		}
		_, err = sub.verifyWrap(env, id, data, es)
		return err
	case len(segs) == 3 && segs[0] == "secrets" && strings.HasSuffix(segs[2], secretSuffix):
		env, key := segs[1], strings.TrimSuffix(segs[2], secretSuffix)
		es, err := sub.EnvState(env)
		if err != nil {
			return err
		}
		_, err = sub.verifySecret(env, key, data, es)
		return err
	case len(segs) == 2 && segs[0] == model.KeyInfoDir && strings.HasSuffix(segs[1], ".json"):
		_, err := sub.envStateFrom(strings.TrimSuffix(segs[1], ".json"), data)
		return err
	case len(segs) == 2 && segs[0] == model.PendingDir && strings.HasSuffix(segs[1], ".json"):
		env := strings.TrimSuffix(segs[1], ".json")
		es, err := sub.EnvState(env)
		if err != nil {
			return err
		}
		_, err = sub.verifyPending(env, data, es)
		return err
	}
	return s.unknownFile(lp)
}

// verifyMachineEntry checks a file in machines/: a marker must have its
// exact content; a machine file is checked by verifyMachine.
func (s *Signed) verifyMachineEntry(name string, data []byte) error {
	lp := "machines/" + name
	project := isProjectVault(s.MachinesDir)
	switch {
	case model.IsMarker(name):
		if !bytes.Equal(data, model.MarkerContent(project)) {
			return members.Unverified("signed vault: %s: marker content changed", lp)
		}
		return nil
	case model.IsSignedMarker(name):
		if !bytes.Equal(data, model.SignedMarkerContent(project)) {
			return members.Unverified("signed vault: %s: marker content changed", lp)
		}
		return nil
	}
	id, ok := strings.CutSuffix(name, ".json")
	if !ok || id == "" {
		return s.unknownFile(lp)
	}
	_, err := s.verifyMachine(id, data)
	return err
}

// verifyMachine checks machines/<id>.json. A self-signed file is valid
// (members.VerifyMachineFile); for a member its signing key must be the
// member key. A pending member (opt-in) may still have an unsigned file:
// its actual key fingerprints must equal the ones genesis pinned.
func (s *Signed) verifyMachine(id string, data []byte) (*types.MachineInfo, error) {
	lp := members.MachinePath(id)
	status := s.State.StatusOf(id)
	if status == members.StatusPending && members.SigSigner(data) == "" {
		var m types.MachineInfo
		if err := json.Unmarshal(data, &m); err != nil || m.ID != id {
			return nil, members.Unverified("signed vault: %s: not a machine file", lp)
		}
		if err := s.checkPinnedKeys(&m); err != nil {
			return nil, err
		}
		return &m, nil
	}
	m, pub, err := members.VerifyMachineFile(data, id, s.VaultID)
	if err != nil {
		return nil, err
	}
	switch status {
	case members.StatusMember:
		cur, _ := s.State.KeyOf(id)
		if !cur.Equal(pub) {
			return nil, keyChangedErr(id)
		}
		if e := s.keyProblems[id]; e != nil {
			return nil, e
		}
	case members.StatusPending:
		if err := s.checkPinnedKeys(m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func keyChangedErr(id string) error {
	return members.Errorf([]error{ErrKeyChanged, ErrUnverified}, "signed vault: machine %s changed its key without a change signed by its previous key", id)
}

// checkPinnedKeys: m's actual classical and pq keys are the ones its member
// entry names (by fingerprint).
func (s *Signed) checkPinnedKeys(m *types.MachineInfo) error {
	e := s.State.Machines[m.ID]
	cfp, pqfp, err := members.KeyFingerprints(m)
	if err != nil || e == nil || cfp != e.Member.PublicKeyFP || pqfp != e.Member.PQFP {
		return members.Unverified("signed vault: %s: keys differ from the keys the vault pinned for %s", members.MachinePath(m.ID), m.ID)
	}
	return nil
}

func (s *Signed) verifyRecordFile(lp, name string, data []byte) error {
	if name == members.GenesisFile {
		_, err := members.ResolveFiles(map[string][]byte{name: data}, s.VaultID, nil)
		return err
	}
	if h, ok := s.State.Accepted[lp]; ok {
		if got, err := signedfile.Hash(data); err == nil && got == h {
			return nil
		}
		return members.Unverified("signed vault: %s: record name does not match its content", lp)
	}
	for _, p := range s.State.Ignored {
		if p.Path == lp {
			return members.Unverified("signed vault: %s: %s", lp, p.Reason)
		}
	}
	return members.Unverified("signed vault: %s: not an accepted membership record", lp)
}

// signedPolicy is policy.json in a signed vault.
type signedPolicy struct {
	MinScheme string `json:"min_scheme"`
	Signed    bool   `json:"signed"`
}

// verifyPolicy checks policy.json: signed by a member, min_scheme hybrid and
// signed true (a signed vault never switches back).
func (s *Signed) verifyPolicy(data []byte) (*model.Policy, error) {
	lp := model.PolicyFileName
	var p signedPolicy
	if err := requireSig(lp, data); err != nil {
		return nil, err
	}
	if err := decodeContent(lp, data, &p); err != nil {
		return nil, err
	}
	if _, err := s.verifyMemberSig(lp, data); err != nil {
		return nil, err
	}
	if p.MinScheme != "hybrid" || !p.Signed {
		return nil, members.Unverified("signed vault: %s: a signed vault's policy must keep min_scheme hybrid and signed true", lp)
	}
	return &model.Policy{MinScheme: p.MinScheme, Signed: p.Signed}, nil
}

// buildPolicy signs policy.json ({"min_scheme":"hybrid","signed":true}).
func buildPolicy(vaultID string, by Signer) ([]byte, error) {
	raw, err := json.Marshal(signedPolicy{MinScheme: "hybrid", Signed: true})
	if err != nil {
		return nil, err
	}
	return signedfile.Sign(raw, signedfile.RoleMember, vaultID, model.PolicyFileName, by.MachineID, by.Key)
}

func (s *Signed) wrapLogical(env, id string) string {
	return s.prefix() + "wrapped_keys/" + env + "/" + id + ".json"
}

// verifyWrap checks a version-3 wrap: content, machine ID = file name,
// member signature and env_sig by the environment key of its key_id.
func (s *Signed) verifyWrap(env, id string, data []byte, es *EnvState) (*model.WrappedKeyV2, error) {
	lp := s.wrapLogical(env, id)
	var w model.WrappedKeyV2
	if err := requireSig(lp, data); err != nil {
		return nil, err
	}
	if err := decodeContent(lp, data, &w); err != nil {
		return nil, err
	}
	if err := w.ValidateSigned(); err != nil {
		return nil, members.Unverified("signed vault: %s: %v", lp, err)
	}
	if w.MachineID != id {
		return nil, members.Unverified("signed vault: %s: machine_id does not match the file name", lp)
	}
	pub, ok := es.keyFor(w.KeyID)
	if !ok {
		if _, err := s.verifyMemberSig(lp, data); err != nil {
			return nil, err
		}
		return nil, members.Unverified("signed vault: %s: environment signature missing or wrong for %s", lp, es.Label)
	}
	if err := s.verifyEnvFile(lp, es.Label, data, pub); err != nil {
		return nil, err
	}
	return &w, nil
}

// MachineStatus is one file of machines/ with its membership status;
// Problem is set (and Status unknown) when the file does not verify.
type MachineStatus struct {
	Info    *types.MachineInfo
	Status  members.Status
	Problem string
}

// Machines lists every machine file, verified or not (listing screens show
// "unverified" instead of failing the list). Markers are skipped.
func (s *Signed) Machines() ([]MachineStatus, error) {
	entries, err := os.ReadDir(s.MachinesDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var out []MachineStatus
	for _, e := range entries {
		name := e.Name()
		id, ok := strings.CutSuffix(name, ".json")
		if e.IsDir() || !ok || model.IsAnyMarker(name) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.MachinesDir, name))
		if err != nil {
			return nil, err
		}
		ms := MachineStatus{Status: members.StatusUnknown}
		m, verr := s.verifyMachine(id, data)
		if verr != nil {
			ms.Problem = verr.Error()
			var loose types.MachineInfo
			if json.Unmarshal(data, &loose) == nil {
				m = &loose
			} else {
				m = &types.MachineInfo{}
			}
			m.ID = id
		} else {
			ms.Status = s.State.StatusOf(id)
		}
		ms.Info = m
		out = append(out, ms)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Info.ID < out[j].Info.ID })
	return out, nil
}

// Commit updates the trust store from this vault (key continuity of every
// member with its verified machine file, every accepted removal) and saves
// it to trustPath. S3/S4 call it after a successful read or write.
func (s *Signed) Commit(trustPath string) error {
	ms, err := s.Machines()
	if err != nil {
		return err
	}
	files := map[string]*types.MachineInfo{}
	for _, m := range ms {
		if m.Problem == "" && (m.Status == members.StatusMember || m.Status == members.StatusPending) {
			files[m.Info.ID] = m.Info
		}
	}
	_, cerr := s.Trust.CheckMachines(s.State, files)
	if err := s.Trust.Save(trustPath); err != nil {
		return err
	}
	return cerr
}
