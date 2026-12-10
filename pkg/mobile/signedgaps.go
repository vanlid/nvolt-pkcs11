package mobile

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iluxav/nvolt/pkg/core/dotenv"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Signed variants of the 25.3 app operations (release 1.0.25.4, S5): new
// environment, rotate, remove machine, .env import / export. The exported
// methods in manage.go and dotenv.go keep their gomobile signatures and call
// these for signed vaults; unsigned vaults never reach this file. They use
// the S2 machinery the CLI uses for the same commands (`pqvolt push` of a new
// environment: Signed.CreateEnv; `pqvolt rotate`: Signed.PrepareRotate;
// `pqvolt machine rm`: Signed.PrepareRemoval + PrepareRevoke / PendingWrite).

// checkOwnKeys checks that m (machineID's verified machine file) holds this
// device's keys: ck's public key and the ML-KEM key ek derived from its
// sealed seed. The same checks and texts as ownRecord.
func checkOwnKeys(m *types.MachineInfo, machineID string, ck ClassicalKey, ek []byte) error {
	der, err := ck.PublicDER()
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if blk, _ := pem.Decode([]byte(m.PublicKey)); blk == nil || !bytes.Equal(blk.Bytes, der) {
		return fmt.Errorf("machine %s in the vault has another device key: it is not this device", machineID)
	}
	if m.PQ == nil {
		return fmt.Errorf("machine %s in the vault has no post-quantum key: join this device again", machineID)
	}
	if got, err := base64.StdEncoding.DecodeString(m.PQ.PublicKey); err != nil || !bytes.Equal(got, ek) {
		return fmt.Errorf("machine %s in the vault has another post-quantum key than this device: "+
			"someone may have changed the record; do not use it, join this device again", machineID)
	}
	return nil
}

// verifiedMachine is machineID's machine file in a signed vault, verified
// (an unverified file is an error with its reason).
func verifiedMachine(sv *vaultops.Signed, machineID string) (*types.MachineInfo, error) {
	ms, err := sv.Machines()
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.Info.ID == machineID {
			if m.Problem != "" {
				return nil, errors.New(m.Problem)
			}
			return m.Info, nil
		}
	}
	return nil, fmt.Errorf("machine %s is not in this repo's machine list: join it first", machineID)
}

// unsealPQ unseals the device's ML-KEM seed (the one biometric prompt) and
// returns the pq key and its encapsulation key.
func unsealPQ(s Sealer, sealedBlob []byte) (hybrid.PQKey, []byte, error) {
	seed, err := seal.UnsealSeed(s, sealedBlob)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	return hybrid.NewMLKEMKeyFromSeed(seed)
}

// learnEnv saves the key chain of env (new or rotated) into the trust store:
// the vault is opened again so the next verified read knows the new key.
func (c *Client) learnEnv(repoID, project, env string) {
	if again, err := c.signedFor(repoID, project); err == nil && again != nil {
		if _, err := again.sv.EnvState(env); err == nil {
			_ = again.commit()
		}
	}
}

// createEnvSigned is CreateEnvironment in a signed vault (the CLI's first
// signed `pqvolt push -e`): after the same refusals, one unseal gives the
// ML-KEM key; this device's verified machine file must hold its keys; its
// signing key is opened with the same keys (no second prompt) and must be a
// member's (Signed.CreateEnv checks the signer); a new master key gets a
// signed keyinfo and this device's signed wrap. The environment stays
// unlocked with the key and the signer.
func (c *Client) createEnvSigned(sr *signedRepo, repoID, project, env, machineID string, ck ClassicalKey, s Sealer, sealedBlob []byte) error {
	if _, err := sr.sv.EnvState(env); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		where := env
		if project != "" {
			where = project + "/" + env
		}
		return fmt.Errorf("environment %s already exists: ask a machine with access to grant this device", where)
	}
	epoch := c.lockEpoch()
	pq, ek, err := unsealPQ(s, sealedBlob)
	if err != nil {
		return fmt.Errorf("new environment: %w", err)
	}
	m, err := verifiedMachine(sr.sv, machineID)
	if err != nil {
		return fmt.Errorf("new environment: %w", err)
	}
	if err := checkOwnKeys(m, machineID, ck, ek); err != nil {
		return fmt.Errorf("new environment: %w", err)
	}
	signer, err := c.openSigner(sr, machineID, ck, pq)
	if err != nil {
		return err
	}
	if signer == nil {
		if sr.sv.State.StatusOf(machineID) == members.StatusPending {
			return members.Unverified("signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", machineID, machineID)
		}
		return errSignerMissing
	}
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		signer.Wipe()
		return err
	}
	ws, err := sr.sv.CreateEnv(env, mk, vaultops.Signer{MachineID: machineID, Key: signer}, nil)
	if err == nil {
		err = applySigned(sr, ws...)
	}
	if err != nil {
		clear(mk)
		signer.Wipe()
		return err
	}
	if err := c.storeKey(epoch, repoID, project, env, machineID, mk, signer); err != nil {
		return fmt.Errorf("environment created; %w", err)
	}
	c.learnEnv(repoID, project, env)
	return nil
}

// rotateSigned is Rotate in a signed vault (`pqvolt rotate`): a new master
// key, every secret re-encrypted and every holder's wrap re-made, signed,
// with the handover signed by the old environment key
// (Signed.PrepareRotate); the signed rotation-pending entry is cleared. The
// environment stays unlocked with the new key and its signer.
func (c *Client) rotateSigned(sr *signedRepo, repoID, project, env string) error {
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return err
	}
	defer clear(mk)
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	epoch := c.lockEpoch()
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return err
	}
	p, err := sr.sv.PrepareRotate(env, mk, newKey, by)
	if err == nil {
		err = vaultops.Apply(vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}})
	}
	if err != nil {
		clear(newKey)
		return err
	}
	if err := c.storeKey(epoch, repoID, project, env, by.MachineID, newKey, by.Key); err != nil {
		c.dropKey(repoID, project, env) // the old key opens nothing now
		return nil
	}
	c.learnEnv(repoID, project, env)
	return nil
}

// signedHoldersAfter lists the machines other than remove whose wrap in env
// verifies (signed vault): who still holds env's key after the removal.
func signedHoldersAfter(sv *vaultops.Signed, env string, remove []string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(sv.WrappedKeysDir, env))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	gone := map[string]bool{}
	for _, id := range remove {
		gone[id] = true
	}
	var out []string
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() || gone[id] {
			continue
		}
		if sv.VerifyFile(filepath.Join(sv.WrappedKeysDir, env, e.Name())) == nil {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// rmKey is one environment's key used by removeMachineSigned: the master
// key, its signer, and whether that signer was opened here (else it belongs
// to the environment's unlocked entry).
type rmKey struct {
	mk    []byte
	by    vaultops.Signer
	fresh bool
}

// removeMachineSigned is RemoveMachine in a signed vault (`pqvolt machine
// rm`): a member or pending member gets a signed removal record
// (Signed.PrepareRemoval: its access and the files it signed that stay
// valid); its machine file goes; each affected environment is rotated with a
// signed plan (Signed.PrepareRevoke: the machine's wrap removed, handover
// signed by the old key), or with rotate false gets a signed rotation-pending
// entry where this device has access (Signed.PendingWrite; elsewhere only the
// wrap is removed: nothing can sign that env's pending file here). A machine
// that never became a member is just deleted. Environments not unlocked are
// unlocked with ck and the one unseal of sealedBlob (their signing keys are
// opened with the same keys: no second prompt); ck/s nil is fine when every
// key needed is unlocked. Everything is computed first and written as one
// unit; rotated environments stay unlocked with their new keys.
func (c *Client) removeMachineSigned(sr *signedRepo, envs []rmEnv, repoID, machineID, selfID string, rotate bool, ck ClassicalKey, s Sealer, sealedBlob []byte) error {
	epoch := c.lockEpoch()
	var pq hybrid.PQKey
	unseal := func(what string) error {
		if pq != nil {
			return nil
		}
		if ck == nil || s == nil {
			return errors.New("remove machine: classical key and sealer are required to unlock " + what)
		}
		var err error
		if pq, _, err = unsealPQ(s, sealedBlob); err != nil {
			return fmt.Errorf("remove machine: %w", err)
		}
		return nil
	}
	var fresh []*sign.PrivateKey // signers opened here and not handed to an unlocked entry
	defer func() {
		for _, k := range fresh {
			k.Wipe()
		}
	}()
	// keyFor returns env's master key (a copy) and signer: the unlocked
	// entry's, else unwrapped and opened with this device's keys.
	keyFor := func(esr *signedRepo, e rmEnv) (rmKey, error) {
		mk, _, err := c.masterKey(repoID, e.project, e.env)
		if err == nil {
			by, err := c.writeSigner(esr, repoID, e.project, e.env)
			if err != nil {
				clear(mk)
				return rmKey{}, err
			}
			return rmKey{mk: mk, by: by}, nil
		}
		if !errors.Is(err, errLocked) {
			return rmKey{}, err
		}
		if err := unseal(e.label()); err != nil {
			return rmKey{}, err
		}
		if mk, err = esr.sv.Unwrap(e.env, selfID, ck, pq); err != nil {
			return rmKey{}, fmt.Errorf("remove machine: unlock %s: %w (nothing changed)", e.label(), err)
		}
		k, err := c.openSigner(esr, selfID, ck, pq)
		if err == nil && k == nil {
			err = errSignerMissing
		}
		if err != nil {
			clear(mk)
			return rmKey{}, err
		}
		return rmKey{mk: mk, by: vaultops.Signer{MachineID: selfID, Key: k}, fresh: true}, nil
	}

	var ch vaultops.Changes
	type rotated struct {
		project, env string
		key          []byte
		signer       *sign.PrivateKey
		fresh        bool
	}
	var news []rotated
	defer func() {
		for _, r := range news {
			clear(r.key)
			if r.fresh && r.signer != nil {
				r.signer.Wipe()
			}
		}
	}()
	var recordBy vaultops.Signer
	now := time.Now().UTC().Truncate(time.Second)
	for _, e := range envs {
		esr, err := c.signedFor(repoID, e.project)
		if err != nil {
			return err
		}
		wrap := filepath.Join(e.v.WrappedKeysDir, e.env, machineID+".json")
		if !rotate && !e.selfAccess {
			ch.Remove = append(ch.Remove, wrap)
			continue
		}
		k, err := keyFor(esr, e)
		if err != nil {
			return err
		}
		if recordBy.Key == nil {
			recordBy = k.by
		}
		if rotate {
			newKey := make([]byte, 32)
			if _, err := rand.Read(newKey); err != nil {
				clear(k.mk)
				return err
			}
			p, err := esr.sv.PrepareRevoke(e.env, k.mk, newKey, k.by, []string{machineID})
			clear(k.mk)
			news = append(news, rotated{e.project, e.env, newKey, k.by.Key, k.fresh})
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			ch.Rotations = append(ch.Rotations, p)
			continue
		}
		if k.fresh {
			fresh = append(fresh, k.by.Key)
		}
		w, err := esr.sv.PendingWrite(e.env, k.mk, k.by, []model.PendingEntry{{MachineID: machineID, RemovedAt: now, RemovedBy: selfID}})
		clear(k.mk)
		if err != nil {
			return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
		}
		ch.Writes = append(ch.Writes, w)
		ch.Remove = append(ch.Remove, wrap)
	}

	switch sr.sv.State.StatusOf(machineID) {
	case members.StatusMember, members.StatusPending:
		if recordBy.Key == nil {
			by, err := c.anySigner(repoID)
			switch {
			case err == nil:
				recordBy = by
			case errors.Is(err, errLocked) || errors.Is(err, errSignerMissing):
				if err := unseal("this device's signing key"); err != nil {
					return err
				}
				k, err := c.openSigner(sr, selfID, ck, pq)
				if err == nil && k == nil {
					err = errSignerMissing
				}
				if err != nil {
					return err
				}
				fresh = append(fresh, k)
				recordBy = vaultops.Signer{MachineID: selfID, Key: k}
			default:
				return err
			}
		}
		w, err := sr.sv.PrepareRemoval(machineID, recordBy)
		if err != nil {
			return err
		}
		ch.Writes = append(ch.Writes, w)
	}
	ch.Remove = append(ch.Remove, filepath.Join(sr.sv.MachinesDir, machineID+".json"))

	if err := vaultops.Apply(ch); err != nil {
		return err
	}
	for i := range news {
		r := &news[i]
		if err := c.storeKey(epoch, repoID, r.project, r.env, selfID, r.key, r.signer); err != nil {
			c.dropKey(repoID, r.project, r.env) // the old key opens nothing now
		}
		r.key, r.signer = nil, nil // stored (or wiped by storeKey): owned by the Client now
	}
	if again, err := c.signedFor(repoID, ""); err == nil && again != nil {
		_ = again.commit()
	}
	for _, e := range envs {
		if rotate {
			c.learnEnv(repoID, e.project, e.env)
		}
	}
	return nil
}

// importDotEnvSigned is ImportDotEnv in a signed vault (`pqvolt push -f`):
// every KEY=VALUE as a signed version-3 secret (Signed.PutSecret), all
// computed first and written as one unit.
func (c *Client) importDotEnvSigned(sr *signedRepo, repoID, project, env string, es []dotenv.Entry) error {
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return err
	}
	defer clear(mk)
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	ws := make([]vaultops.SignedWrite, 0, len(es))
	for _, e := range es {
		w, err := sr.sv.PutSecret(env, e.Key, e.Value, mk, by)
		if err != nil {
			return fmt.Errorf("encrypt %s: %w", e.Key, err)
		}
		ws = append(ws, w)
	}
	return applySigned(sr, ws...)
}

// exportDotEnvSigned is ExportDotEnv in a signed vault: every secret
// through the verified reveal (Signed.RevealSecret); a file that does not
// verify (or holds an older key) fails the whole export with its name.
func (c *Client) exportDotEnvSigned(sr *signedRepo, repoID, project, env string) (string, error) {
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return "", err
	}
	defer clear(mk)
	es, err := os.ReadDir(filepath.Join(sr.sv.SecretsDir, env))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	out := map[string]string{}
	for _, e := range es {
		key, ok := strings.CutSuffix(e.Name(), secretSuffix)
		if e.IsDir() || !ok {
			continue
		}
		val, err := sr.sv.RevealSecret(env, key, mk)
		if err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
		out[key] = val
	}
	if len(out) == 0 {
		return "", fmt.Errorf("no secrets in %s", env)
	}
	if err := sr.commit(); err != nil {
		return "", err
	}
	return dotenv.Format(out), nil
}
