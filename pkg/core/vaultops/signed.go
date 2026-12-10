package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/trust"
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
