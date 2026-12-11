package vaultops

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

var keyIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// EnvState is a verified environment key: its label, current master-key ID
// and environment public key, and the earlier keys (key ID → env public key)
// from the keyinfo history.
type EnvState struct {
	Label, KeyID string
	Public       sign.PublicKey
	Older        map[string]sign.PublicKey
	Info         *model.EnvKeyInfo
	// Behind: the trust store knows a newer key of this environment (an
	// older branch, or files rolled back in git). Readable, never written
	// (review 25.4 A3: the newer key may revoke a machine that holds this one).
	Behind bool
	// Newest is the newest key fingerprint the trust store knows (Behind).
	Newest string
}

// ErrEnvBehind: an environment's key on disk is older than the newest key
// this machine has seen for it; writers refuse it.
var ErrEnvBehind = errors.New("environment key is older than this machine has seen")

// writable refuses an environment state that is behind the trust store.
func (e *EnvState) writable() error {
	if !e.Behind {
		return nil
	}
	return members.Errorf([]error{ErrEnvBehind}, "signed vault: environment %s is older than this machine has seen (its key was rotated after this one): "+
		"nothing is written under an older key; pull, or switch to the branch with the current key", e.Label)
}

// writableEnvState is EnvState for a writer: it refuses a key the trust
// store knows was rotated away (ErrEnvBehind).
func (s *Signed) writableEnvState(env string) (*EnvState, error) {
	es, err := s.EnvState(env)
	if err != nil {
		return nil, err
	}
	if err := es.writable(); err != nil {
		return nil, err
	}
	return es, nil
}

// keyFor returns the environment public key of a master-key ID (current or
// older).
func (e *EnvState) keyFor(keyID string) (sign.PublicKey, bool) {
	if keyID == e.KeyID {
		return e.Public, true
	}
	p, ok := e.Older[keyID]
	return p, ok
}

// envKeys derives the environment signing key and the master-key ID.
func envKeys(mk []byte) (*sign.PrivateKey, string, error) {
	k, err := sign.EnvKeyFromMaster(mk)
	if err != nil {
		return nil, "", err
	}
	id, err := sign.MasterKeyID(mk)
	if err != nil {
		k.Wipe()
		return nil, "", err
	}
	return k, id, nil
}

// BuildKeyInfo builds keyinfo/<env>.json for master key mk at logical path
// path: signed by the member (by) and the environment key of mk, and for a
// rotation (prev set, prevMK its master key) also by the previous
// environment key ("prev_env_sig"); History = prev.History + prev's key.
func BuildKeyInfo(project, env string, mk []byte, prev *model.EnvKeyInfo, prevMK []byte, by Signer, vaultID, path string) ([]byte, error) {
	envKey, keyID, err := envKeys(mk)
	if err != nil {
		return nil, err
	}
	defer envKey.Wipe()
	ki := model.EnvKeyInfo{
		V: 1, Project: project, Env: env, KeyID: keyID, EnvPublic: members.PublicOf(envKey.Public()),
		RotatedBy: by.MachineID, RotatedAt: time.Now().UTC().Truncate(time.Second),
	}
	var prevKey *sign.PrivateKey
	if prev != nil {
		var prevID string
		if prevKey, prevID, err = envKeys(prevMK); err != nil {
			return nil, fmt.Errorf("signed vault: previous master key: %w", err)
		}
		defer prevKey.Wipe()
		if prevID != prev.KeyID {
			return nil, errors.New("signed vault: the previous master key does not match the environment's key")
		}
		if prevID == keyID {
			return nil, errors.New("signed vault: new master key equals the old one")
		}
		ref := model.EnvKeyRef{KeyID: prev.KeyID, EnvPublic: prev.EnvPublic}
		ki.History = append(append([]model.EnvKeyRef{}, prev.History...), ref)
		ki.Prev = &ref
	}
	raw, err := json.Marshal(ki)
	if err != nil {
		return nil, err
	}
	out, err := signedfile.Sign(raw, signedfile.RoleMember, vaultID, path, by.MachineID, by.Key)
	if err != nil {
		return nil, err
	}
	if out, err = signedfile.Sign(out, signedfile.RoleEnv, vaultID, path, "", envKey); err != nil {
		return nil, err
	}
	if prevKey != nil {
		if out, err = signedfile.Sign(out, signedfile.RolePrevEnv, vaultID, path, "", prevKey); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// verifyKeyInfo checks a keyinfo file's content and signatures (not the
// trust store): member signature, env_sig by its own env_public, project and
// env equal to the path's, and for a rotation prev == last(history) and
// prev_env_sig by prev's key. It returns the parsed record and its key chain
// (fingerprints oldest → current).
func (s *Signed) verifyKeyInfo(env string, data []byte) (*model.EnvKeyInfo, []string, error) {
	lp := s.prefix() + model.KeyInfoDir + "/" + env + ".json"
	label := s.Label(env)
	var ki model.EnvKeyInfo
	if err := requireSig(lp, data); err != nil {
		return nil, nil, err
	}
	if err := decodeContent(lp, data, &ki); err != nil {
		return nil, nil, err
	}
	if _, err := s.verifyMemberSig(lp, data); err != nil {
		return nil, nil, err
	}
	bad := func(why string) error { return members.Unverified("signed vault: %s: %s", lp, why) }
	if ki.V != 1 {
		return nil, nil, bad(fmt.Sprintf("unsupported version %d", ki.V))
	}
	if ki.Project != s.Project || ki.Env != env {
		return nil, nil, bad("project or environment does not match the file's path")
	}
	if !keyIDRE.MatchString(ki.KeyID) {
		return nil, nil, bad("invalid key_id")
	}
	pub, err := members.PublicFrom(ki.EnvPublic)
	if err != nil {
		return nil, nil, bad(err.Error())
	}
	if err := s.verifyEnvSig(lp, label, data, pub); err != nil {
		return nil, nil, err
	}
	var chain []string
	seen := map[string]bool{ki.KeyID: true}
	for _, h := range ki.History {
		p, err := members.PublicFrom(h.EnvPublic)
		if err != nil || !keyIDRE.MatchString(h.KeyID) || seen[h.KeyID] {
			return nil, nil, bad("invalid key history")
		}
		seen[h.KeyID] = true
		chain = append(chain, p.Fingerprint())
	}
	chain = append(chain, pub.Fingerprint())
	if ki.Prev == nil {
		if len(ki.History) != 0 {
			return nil, nil, bad("key history without a previous key")
		}
		if _, err := signedfile.Verify(data, signedfile.RolePrevEnv, s.VaultID, lp, pub); err == nil || !isNotSigned(err) {
			return nil, nil, bad("handover signature without a previous key")
		}
	} else {
		if len(ki.History) == 0 || ki.History[len(ki.History)-1] != *ki.Prev {
			return nil, nil, bad("previous key is not the last key of the history")
		}
		prevPub, _ := members.PublicFrom(ki.Prev.EnvPublic)
		if _, err := signedfile.Verify(data, signedfile.RolePrevEnv, s.VaultID, lp, prevPub); err != nil {
			return nil, nil, members.Unverified("signed vault: %s: environment %s changed its key without a handover from the previous key", lp, label)
		}
	}
	return &ki, chain, nil
}

func isNotSigned(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not signed")
}

// EnvState reads and verifies keyinfo/<env>.json and checks its key chain
// against the trust store (learnt in memory; Commit saves): a newer key
// needs a handover, an older branch is accepted, a fork or re-created
// environment is refused (ErrEnvFork).
func (s *Signed) EnvState(env string) (*EnvState, error) {
	if err := checkName("environment", env); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(s.keyInfoPath(env))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("signed vault: environment %s has no %s: %w", s.Label(env), s.prefix()+model.KeyInfoDir+"/"+env+".json", os.ErrNotExist)
	}
	if err != nil {
		return nil, err
	}
	return s.envStateFrom(env, data)
}

func (s *Signed) envStateFrom(env string, data []byte) (*EnvState, error) {
	ki, chain, err := s.verifyKeyInfo(env, data)
	if err != nil {
		return nil, err
	}
	label := s.Label(env)
	if _, err := s.Trust.CheckEnv(label, chain); err != nil {
		return nil, err
	}
	pub, _ := members.PublicFrom(ki.EnvPublic)
	es := &EnvState{Label: label, KeyID: ki.KeyID, Public: pub, Older: map[string]sign.PublicKey{}, Info: ki}
	if stored := s.Trust.Envs[label]; len(stored) > len(chain) {
		es.Behind, es.Newest = true, stored[len(stored)-1]
	}
	for _, h := range ki.History {
		p, _ := members.PublicFrom(h.EnvPublic)
		es.Older[h.KeyID] = p
	}
	return es, nil
}

// verifyEnvFile checks a file that needs environment access (wrap, secret,
// rotation-pending): member signature and env_sig by envPub.
func (s *Signed) verifyEnvFile(lp, label string, data []byte, envPub sign.PublicKey) error {
	if _, err := s.verifyMemberSig(lp, data); err != nil {
		return err
	}
	return s.verifyEnvSig(lp, label, data, envPub)
}

func (s *Signed) pendingLogical(env string) string {
	return s.prefix() + model.PendingDir + "/" + env + ".json"
}

func (s *Signed) verifyPending(env string, data []byte, es *EnvState) (*model.EnvPending, error) {
	lp := s.pendingLogical(env)
	var p model.EnvPending
	if err := requireSig(lp, data); err != nil {
		return nil, err
	}
	if err := decodeContent(lp, data, &p); err != nil {
		return nil, err
	}
	if err := s.verifyEnvFile(lp, es.Label, data, es.Public); err != nil {
		return nil, err
	}
	if p.V != 1 || p.Project != s.Project || p.Env != env {
		return nil, members.Unverified("signed vault: %s: project or environment does not match the file's path", lp)
	}
	return &p, nil
}

// RotationPending returns the verified pending removals of env (none when
// rotation-pending/<env>.json is absent).
func (s *Signed) RotationPending(env string) ([]model.PendingEntry, error) {
	data, err := readOptional(s.pendingPath(env))
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	es, err := s.EnvState(env)
	if err != nil {
		return nil, err
	}
	p, err := s.verifyPending(env, data, es)
	if err != nil {
		return nil, err
	}
	return p.Removed, nil
}

// buildPending signs rotation-pending/<env>.json for the current key mk.
func (s *Signed) buildPending(env string, mk []byte, by Signer, entries []model.PendingEntry) ([]byte, error) {
	envKey, _, err := envKeys(mk)
	if err != nil {
		return nil, err
	}
	defer envKey.Wipe()
	if entries == nil {
		entries = []model.PendingEntry{}
	}
	raw, err := json.Marshal(model.EnvPending{V: 1, Project: s.Project, Env: env, Removed: entries})
	if err != nil {
		return nil, err
	}
	return s.signFile(raw, s.pendingLogical(env), by, envKey)
}
