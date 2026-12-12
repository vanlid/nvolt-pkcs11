package vaultops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// ProblemKind classifies a VerifyAll problem.
type ProblemKind string

const (
	ProblemUnverified    ProblemKind = "unverified"     // the file fails verification and is not used
	ProblemStaleKey      ProblemKind = "stale-key"      // a valid secret or wrap of an older master key
	ProblemPendingMember ProblemKind = "pending-member" // a member from opt-in that cannot sign until vouched
	ProblemIgnoredRecord ProblemKind = "ignored-record" // a membership record (or ID) not used
)

// Problem is one VerifyAll finding: the logical path ("" for a machine ID
// problem without a file) and the exact refusal text.
type Problem struct {
	Path, Reason string
	Kind         ProblemKind
}

// VerifyAll checks every signature in the vault (spec 6: "vault verify checks
// every signature and reports all failures"): every file of every project,
// the membership records resolution ignored, pending members, and valid
// secrets and wraps of an older master key. Sorted by path, then kind.
func (s *Signed) VerifyAll() ([]Problem, error) {
	files, err := s.allFiles()
	if err != nil {
		return nil, err
	}
	ignored := map[string]bool{}
	var out []Problem
	for _, p := range s.State.Ignored {
		text := "signed vault: " + p.Reason
		if p.Path != "" {
			text = "signed vault: " + p.Path + ": " + p.Reason
			ignored[p.Path] = true
		}
		out = append(out, Problem{Path: p.Path, Reason: text, Kind: ProblemIgnoredRecord})
	}
	for _, abs := range files {
		lp, err := s.LogicalPath(abs)
		if err != nil {
			out = append(out, Problem{Path: filepath.ToSlash(abs), Reason: err.Error(), Kind: ProblemUnverified})
			continue
		}
		if ignored[lp] {
			continue
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		if err := s.verifyData(lp, data); err != nil {
			out = append(out, Problem{Path: lp, Reason: err.Error(), Kind: ProblemUnverified})
			continue
		}
		if p, ok := s.staleProblem(lp, data); ok {
			out = append(out, p)
		}
	}
	ids := make([]string, 0, len(s.State.Machines))
	for id := range s.State.Machines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if s.State.StatusOf(id) == members.StatusPending {
			out = append(out, Problem{Path: members.MachinePath(id), Reason: members.Unverified(
				"signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", id, id).Error(),
				Kind: ProblemPendingMember})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

// CheckWritten checks a file this machine wrote, again after a pull brought
// other machines' commits under it (review 25.4 B-M1): it must verify, and a
// secret or wrap must hold its environment's current key (another machine
// may have rotated meanwhile, e.g. to revoke a machine that holds the old
// key).
func (s *Signed) CheckWritten(abs string) error {
	if err := s.VerifyFile(abs); err != nil {
		return err
	}
	lp, err := s.LogicalPath(abs)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return err
	}
	if p, stale := s.staleProblem(lp, data); stale {
		return members.Errorf([]error{ErrStaleKey, ErrUnverified}, "%s", p.Reason)
	}
	return nil
}

// staleProblem reports a verified secret or wrap whose key ID is not its
// environment's current key.
func (s *Signed) staleProblem(lp string, data []byte) (Problem, bool) {
	segs := strings.Split(lp, "/")
	sub := s
	if s.State.Layout == members.LayoutOrg {
		if len(segs) < 2 {
			return Problem{}, false
		}
		sub, segs = s.forProject(segs[0]), segs[1:]
	}
	if len(segs) != 3 || (segs[0] != "secrets" && segs[0] != "wrapped_keys") {
		return Problem{}, false
	}
	es, err := sub.EnvState(segs[1])
	if err != nil {
		return Problem{}, false
	}
	var keyID string
	if segs[0] == "secrets" {
		sec, err := parseSecretV3(lp, data)
		if err != nil {
			return Problem{}, false
		}
		keyID = sec.KeyID
		if keyID != es.KeyID {
			key := strings.TrimSuffix(segs[2], secretSuffix)
			return Problem{Path: lp, Reason: staleSecretErr(key, es.Label, keyID, es.KeyID).Error(), Kind: ProblemStaleKey}, true
		}
		return Problem{}, false
	}
	var w model.WrappedKeyV2
	if decodeContent(lp, data, &w) != nil || w.KeyID == es.KeyID {
		return Problem{}, false
	}
	return Problem{Path: lp, Reason: "signed vault: " + lp + ": wrap holds an older key", Kind: ProblemStaleKey}, true
}

// StaleSecret is a valid secret encrypted under an older master key (a
// branch that added it merged after another branch rotated; spec 9).
// Holders are machines that likely held that key: the machine that rotated
// away from it (when it is the previous key), members whose current wrap
// came from that rotation, and machines still holding a wrap of that key.
// S3 confirms from git history.
type StaleSecret struct {
	Path, Env, Key, KeyID string
	Holders               []string
}

// StaleSecrets lists env's stale secrets.
func (s *Signed) StaleSecrets(env string) ([]StaleSecret, error) {
	es, err := s.EnvState(env)
	if err != nil {
		return nil, err
	}
	paths, err := listFiles(filepath.Join(s.SecretsDir, env), secretSuffix)
	if err != nil {
		return nil, err
	}
	holders, _, err := s.signedHolders(env, es)
	if err != nil {
		return nil, err
	}
	var out []StaleSecret
	for _, p := range paths {
		key := strings.TrimSuffix(filepath.Base(p), secretSuffix)
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		sec, err := s.verifySecret(env, key, data, es)
		if err != nil || sec.KeyID == es.KeyID {
			continue
		}
		hs := map[string]bool{}
		if es.Info.Prev != nil && es.Info.Prev.KeyID == sec.KeyID && es.Info.RotatedBy != "" {
			hs[es.Info.RotatedBy] = true
		}
		for _, id := range holders {
			wd, _ := os.ReadFile(s.wrapPath(env, id))
			w, err := s.verifyWrap(env, id, wd, es)
			if err != nil {
				continue
			}
			st := s.State.StatusOf(id)
			if w.KeyID == sec.KeyID || (w.KeyID == es.KeyID && st == members.StatusMember) {
				hs[id] = true
			}
		}
		var list []string
		for id := range hs {
			list = append(list, id)
		}
		sort.Strings(list)
		out = append(out, StaleSecret{Path: s.secretLogical(env, key), Env: env, Key: key, KeyID: sec.KeyID, Holders: list})
	}
	return out, nil
}

// CheckOldWrap verifies a wrap file's content taken from history (spec 9):
// it must name machineID, carry a member signature by a current member's
// current key (never a removed machine's, Q9) and an env_sig by the
// environment key of its key_id (the current key or one of the keyinfo
// history). It returns that key ID.
func (s *Signed) CheckOldWrap(env, machineID string, data []byte) (keyID string, err error) {
	w, err := s.checkOldWrap(env, machineID, data)
	if err != nil {
		return "", err
	}
	return w.KeyID, nil
}

func (s *Signed) checkOldWrap(env, machineID string, data []byte) (*model.WrappedKeyV2, error) {
	es, err := s.EnvState(env)
	if err != nil {
		return nil, err
	}
	lp := s.wrapLogical(env, machineID)
	if err := requireSig(lp, data); err != nil {
		return nil, err
	}
	var w model.WrappedKeyV2
	if err := decodeContent(lp, data, &w); err != nil {
		return nil, err
	}
	if err := w.ValidateSigned(); err != nil {
		return nil, members.Unverified("signed vault: %s: %v", lp, err)
	}
	if w.MachineID != machineID {
		return nil, members.Unverified("signed vault: %s: machine_id does not match the file name", lp)
	}
	// Only a current member's current key counts: a removed machine's (or a
	// replaced key's) signature never repairs anything, since git gives no
	// trusted time order (user ruling 2026-12-11, Q9). Re-grant or rotate.
	signer := members.SigSigner(data)
	if s.State.StatusOf(signer) == members.StatusRemoved {
		return nil, members.Unverified("signed vault: %s: signed by %s, which was removed: re-grant the machine or rotate the environment instead", lp, signer)
	}
	k, ok := s.State.KeyOf(signer)
	if !ok {
		return nil, members.Unverified("signed vault: %s: signer %s is not a member", lp, signer)
	}
	if _, err := signedfile.Verify(data, signedfile.RoleMember, s.VaultID, lp, k); err != nil {
		return nil, members.Unverified("signed vault: %s: not signed with %s's current key: re-grant the machine or rotate the environment instead", lp, signer)
	}
	pub, known := es.keyFor(w.KeyID)
	if !known {
		return nil, members.Unverified("signed vault: %s: environment signature missing or wrong for %s", lp, es.Label)
	}
	if err := s.verifyEnvSig(lp, es.Label, data, pub); err != nil {
		return nil, err
	}
	return &w, nil
}

// OpenOldWrap is CheckOldWrap followed by unwrapping with the machine's keys;
// the recovered key's ID must equal the wrap's key_id.
func (s *Signed) OpenOldWrap(env, machineID string, data []byte, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	w, err := s.checkOldWrap(env, machineID, data)
	if err != nil {
		return nil, err
	}
	return s.openWrap(env, machineID, w, ck, pq)
}

// RepairSecret re-encrypts a stale secret: oldMK must be the key the secret
// names (sign.MasterKeyID), curMK the environment's current key; the result
// is signed by by and the current environment key.
func (s *Signed) RepairSecret(env, key string, oldMK, curMK []byte, by Signer) (SignedWrite, error) {
	if err := s.checkBy(by); err != nil {
		return SignedWrite{}, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return SignedWrite{}, err
	}
	if err := checkName("key", key); err != nil {
		return SignedWrite{}, err
	}
	data, err := os.ReadFile(s.secretPath(env, key))
	if err != nil {
		return SignedWrite{}, err
	}
	sec, err := s.verifySecret(env, key, data, es)
	if err != nil {
		return SignedWrite{}, err
	}
	lp := s.secretLogical(env, key)
	if sec.KeyID == es.KeyID {
		return SignedWrite{}, fmt.Errorf("signed vault: %s: already encrypted with the current key", lp)
	}
	if id, err := sign.MasterKeyID(oldMK); err != nil || id != sec.KeyID {
		return SignedWrite{}, fmt.Errorf("signed vault: %s: the old key is not the key this secret was encrypted with (%s)", lp, id8(sec.KeyID))
	}
	value, err := OpenSecretV3(data, oldMK, s.Project, env, key)
	if err != nil {
		return SignedWrite{}, err
	}
	out, err := s.sealSigned(env, key, value, curMK, es, by)
	if err != nil {
		return SignedWrite{}, err
	}
	return SignedWrite{Path: s.secretPath(env, key), Data: out}, nil
}

// RotatedAfterRemoval reports whether the environment moved away from keyID
// after a machine with access was removed (spec 9: the repair then warns
// that the removed machine could read the value). Without git history the
// order is not known, so it is conservative: keyID is an older key and some
// accepted removal lists this environment in its access list. (A removal
// without a record, rotation-pending only, is cleared by the rotation and
// leaves no trace in the vault; S3 can read it from git history.)
func (s *Signed) RotatedAfterRemoval(env, keyID string) (bool, error) {
	es, err := s.EnvState(env)
	if err != nil {
		return false, err
	}
	if _, older := es.Older[keyID]; !older {
		if keyID == es.KeyID {
			return false, nil
		}
		return false, errors.New("signed vault: unknown key ID for " + es.Label)
	}
	for _, rm := range s.State.Removals {
		for _, l := range rm.Access {
			if l == es.Label {
				return true, nil
			}
		}
	}
	return false, nil
}
