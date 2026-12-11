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
	"unicode"
	"unicode/utf8"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/projectname"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// 25.3 app gaps compared with the CLI: new project / environment (the CLI's
// first `push -p <new> -e <new>`), rotate without revoke (`pqvolt rotate`),
// remove a machine everywhere (`pqvolt machine rm`). .env import/export is in
// dotenv.go.

// maxEnvName bounds an environment name (a directory name in git).
const maxEnvName = 64

// NormalizeProjectName returns the name a new project of an org vault gets:
// the CLI's rule (`pqvolt push -p`, pkg/core/projectname): ASCII letters,
// digits, '-' and '_' kept, everything else '-', runs of '-' collapsed, ends
// trimmed, lowercased. Refused: a name that sanitizes to "" or to "machines"
// (the machine directory).
func NormalizeProjectName(name string) (string, error) {
	p := projectname.Sanitize(name)
	switch {
	case p == "":
		return "", errors.New("a project name needs at least one letter or digit")
	case p == vault.MachinesDir:
		return "", fmt.Errorf("%q is reserved for the machine list", p)
	}
	return p, nil
}

// ValidateEnvironmentName checks a new environment's name. The CLI takes any
// `-e` name as a directory name; the apps refuse what could not be one
// everywhere: empty, longer than 64 bytes, '/', '\', a control character,
// spaces at either end, a leading '.', or invalid UTF-8.
func ValidateEnvironmentName(name string) error {
	switch {
	case name == "":
		return errors.New("an environment name is required")
	case len(name) > maxEnvName:
		return fmt.Errorf("an environment name has at most %d characters", maxEnvName)
	case !utf8.ValidString(name):
		return errors.New("the environment name is not valid text")
	case strings.TrimSpace(name) != name:
		return errors.New("an environment name cannot start or end with a space")
	case strings.HasPrefix(name, "."):
		return errors.New("an environment name cannot start with '.'")
	case strings.ContainsAny(name, `/\`):
		return errors.New(`an environment name cannot contain '/' or '\'`)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("an environment name cannot contain control characters")
		}
	}
	return nil
}

// envInUse reports whether environment already has content: any file under
// wrapped_keys/<env>/ or secrets/<env>/ (stricter than the CLI's check,
// which ignores wraps of unregistered machines: a new key must never sit next
// to anything of an older one).
func envInUse(v vaultops.Vault, environment string) (bool, error) {
	for _, d := range []string{filepath.Join(v.WrappedKeysDir, environment), filepath.Join(v.SecretsDir, environment)} {
		es, err := os.ReadDir(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if len(es) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ownRecord returns machineID's record and checks that its keys are this
// device's: the classical SPKI equals ck's public key and the ML-KEM key
// equals the one derived from the sealed seed (unsealing it with s: the
// biometric prompt). A record planted or changed in git therefore never gets
// a new master key wrapped for someone else's keys.
func ownRecord(v vaultops.Vault, machineID string, ck ClassicalKey, s Sealer, sealedBlob []byte) (*types.MachineInfo, error) {
	ms, err := v.ListMachines()
	if err != nil {
		return nil, err
	}
	var m *types.MachineInfo
	for _, x := range ms {
		if x.ID == machineID {
			m = x
		}
	}
	if m == nil {
		return nil, fmt.Errorf("machine %s is not in this repo's machine list: join it first", machineID)
	}
	der, err := ck.PublicDER()
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	if blk, _ := pem.Decode([]byte(m.PublicKey)); blk == nil || !bytes.Equal(blk.Bytes, der) {
		return nil, fmt.Errorf("machine %s in the vault has another device key: it is not this device", machineID)
	}
	seed, err := seal.UnsealSeed(s, sealedBlob)
	if err != nil {
		return nil, err
	}
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	clear(seed)
	if err != nil {
		return nil, err
	}
	if m.PQ == nil {
		return nil, fmt.Errorf("machine %s in the vault has no post-quantum key: join this device again", machineID)
	}
	if got, err := base64.StdEncoding.DecodeString(m.PQ.PublicKey); err != nil || !bytes.Equal(got, ek) {
		return nil, fmt.Errorf("machine %s in the vault has another post-quantum key than this device: "+
			"someone may have changed the record; do not use it, join this device again", machineID)
	}
	return m, nil
}

// CreateEnvironment creates environment in project (an org vault project, new
// or existing; "" for a project vault) the way the CLI's first `pqvolt push
// -p <project> -e <environment>` does: a fresh random 32-byte master key,
// wrapped for this device's machine only (per vault policy: v2 for a machine
// with an ML-KEM key, the hybrid marker first), in the local clone. Push
// publishes it. The environment stays unlocked on this device with the new
// key, so secrets can be added at once.
//
// The repo is synced first. Before anything is written, machineID's record
// must be this device's keys (ck, and the ML-KEM key from sealedBlob: one
// biometric prompt). Refused, writing nothing: an environment that already
// has wraps or secrets, an invalid name (ValidateEnvironmentName; for an org
// vault project must already be the NormalizeProjectName form), a project
// vault given a project, an org vault without one, rotation leftovers.
func (c *Client) CreateEnvironment(repoID, project, environment, machineID string, ck ClassicalKey, s Sealer, sealedBlob []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ck == nil || s == nil {
		return errors.New("new environment: classical key and sealer are required")
	}
	if err := ValidateEnvironmentName(environment); err != nil {
		return err
	}
	if err := checkName("machine id", machineID); err != nil {
		return err
	}
	if project != "" {
		norm, err := NormalizeProjectName(project)
		if err != nil {
			return err
		}
		if norm != project {
			return fmt.Errorf("invalid project name %q (it would be %q)", project, norm)
		}
	}
	if _, _, err := c.envVault(repoID, project, environment); err != nil {
		return err
	}
	if err := c.sync(repoID); err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	if err := v.CheckNoRotationLeftovers(); err != nil {
		return err
	}
	used, err := envInUse(v, environment)
	if err != nil {
		return err
	}
	if used {
		where := environment
		if project != "" {
			where = project + "/" + environment
		}
		return fmt.Errorf("environment %s already exists: ask a machine with access to grant this device", where)
	}
	if sr != nil {
		return c.createEnvSigned(sr, repoID, project, environment, machineID, ck, s, sealedBlob)
	}
	epoch := c.lockEpoch()
	m, err := ownRecord(v, machineID, ck, s, sealedBlob)
	if err != nil {
		return fmt.Errorf("new environment: %w", err)
	}
	if err := v.CheckWrappable(m); err != nil {
		return err
	}
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		return err
	}
	if err := v.WrapAll([]*types.MachineInfo{m}, environment, mk, machineID); err != nil {
		clear(mk)
		return err
	}
	if err := c.storeKey(epoch, repoID, project, environment, machineID, mk, nil); err != nil {
		return fmt.Errorf("environment created; %w", err)
	}
	return nil
}

// Rotate replaces environment's master key (`pqvolt rotate -e`): every
// secret is re-encrypted and the new key wrapped for every registered machine
// that has access, all computed in memory first (nothing is written on
// failure); the access list is unchanged. It clears the environment's
// rotation-pending entry. The environment must be unlocked; this device keeps
// it unlocked with the new key. Push publishes it as one commit.
func (c *Client) Rotate(repoID, project, environment string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	if sr != nil {
		return c.rotateSigned(sr, repoID, project, environment)
	}
	mk, self, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	epoch := c.lockEpoch()
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return err
	}
	p, err := v.PrepareRotate(environment, mk, newKey, self)
	if err != nil {
		clear(newKey)
		return err
	}
	if err := vaultops.Apply(vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}}); err != nil {
		clear(newKey)
		return err
	}
	if err := c.storeKey(epoch, repoID, project, environment, self, newKey, nil); err != nil {
		c.dropKey(repoID, project, environment) // the old key opens nothing now
	}
	return nil
}

// rmEnv is one environment holding a wrap of the machine being removed.
type rmEnv struct {
	project, env string
	v            vaultops.Vault
	lastHolder   bool // nobody else could open it afterwards
	selfAccess   bool // this device has a wrap there (can rotate it)
}

func (e rmEnv) label() string {
	if e.project == "" {
		return e.env
	}
	return e.project + "/" + e.env
}

type rmEnvJSON struct {
	Project    string `json:"project"`
	Env        string `json:"env"`
	Label      string `json:"label"`
	LastHolder bool   `json:"last_holder"`
	CanRotate  bool   `json:"can_rotate"`
}

type rmPlanJSON struct {
	MachineID string      `json:"machine_id"`
	Hostname  string      `json:"hostname"`
	Envs      []rmEnvJSON `json:"envs"`
	CanRemove bool        `json:"can_remove"`
	Reason    string      `json:"reason"`
	CanRotate bool        `json:"can_rotate"`
	// RotateReason says why rotating is not possible ("" when it is).
	RotateReason string `json:"rotate_reason"`
	// Managed: without rotation the removal is recorded as rotation pending
	// (false: an upstream-only vault, nothing records it).
	Managed bool `json:"managed"`
}

// removalPlan collects what removing machineID would touch. selfID is this
// device's machine ID in the repo ("" when it has none).
func (c *Client) removalPlan(repoID, machineID, selfID string) (*rmPlanJSON, []rmEnv, vaultops.Vault, error) {
	return c.removalPlanFor(nil, repoID, machineID, selfID)
}

// removalPlanFor is removalPlan; sr non-nil (a signed vault) counts as
// holders only the wraps that verify (signedHoldersAfter).
func (c *Client) removalPlanFor(sr *signedRepo, repoID, machineID, selfID string) (*rmPlanJSON, []rmEnv, vaultops.Vault, error) {
	if err := checkName("machine id", machineID); err != nil {
		return nil, nil, vaultops.Vault{}, err
	}
	if selfID != "" {
		if err := checkName("machine id", selfID); err != nil {
			return nil, nil, vaultops.Vault{}, err
		}
	}
	root, dir, err := c.vaultFor(repoID, "")
	if err != nil {
		return nil, nil, root, err
	}
	ms, err := root.ListMachines()
	if err != nil {
		return nil, nil, root, err
	}
	plan := &rmPlanJSON{MachineID: machineID, Envs: []rmEnvJSON{}}
	found := false
	for _, m := range ms {
		if m.ID == machineID {
			found, plan.Hostname = true, m.Hostname
		}
	}
	if !found {
		return nil, nil, root, fmt.Errorf("machine %s is not in this repo's machine list", machineID)
	}
	if plan.Managed, err = root.Managed(); err != nil {
		return nil, nil, root, err
	}
	projects := []string{""}
	if detectKind(dir) == kindOrg {
		projects = nil
		ds, err := subdirs(dir)
		if err != nil {
			return nil, nil, root, err
		}
		for _, d := range ds {
			if d != vault.MachinesDir && isDir(filepath.Join(dir, d, vault.WrappedKeysDir)) {
				projects = append(projects, d)
			}
		}
		sort.Strings(projects)
	}
	var envs []rmEnv
	for _, project := range projects {
		v, _, err := c.vaultFor(repoID, project)
		if err != nil {
			return nil, nil, root, err
		}
		if err := v.CheckNoRotationLeftovers(); err != nil {
			return nil, nil, root, err
		}
		names, err := subdirs(v.WrappedKeysDir)
		if err != nil {
			return nil, nil, root, err
		}
		sort.Strings(names)
		for _, env := range names {
			if !fileExists(filepath.Join(v.WrappedKeysDir, env, machineID+".json")) {
				continue
			}
			var holders []string
			if sr == nil {
				holders, err = v.HoldersAfter(env, []string{machineID})
			} else {
				var esr *signedRepo
				if esr, err = c.signedFor(repoID, project); err == nil {
					holders, err = signedHoldersAfter(esr.sv, env, []string{machineID})
				}
			}
			if err != nil {
				return nil, nil, root, fmt.Errorf("%s: %w", env, err)
			}
			e := rmEnv{project: project, env: env, v: v, lastHolder: len(holders) == 0,
				selfAccess: selfID != "" && fileExists(filepath.Join(v.WrappedKeysDir, env, selfID+".json"))}
			envs = append(envs, e)
			plan.Envs = append(plan.Envs, rmEnvJSON{Project: project, Env: env, Label: e.label(),
				LastHolder: e.lastHolder, CanRotate: e.selfAccess && !e.lastHolder})
		}
	}
	var last, cannot []string
	for _, e := range envs {
		if e.lastHolder {
			last = append(last, e.label())
		} else if !e.selfAccess {
			cannot = append(cannot, e.label())
		}
	}
	switch {
	case selfID != "" && machineID == selfID:
		plan.Reason = "this device cannot remove its own machine: remove it from another device or computer"
	case len(last) > 0:
		plan.Reason = fmt.Sprintf("no other machine could open %s any more (its secrets would become unreadable): "+
			"grant another machine first, or retire it with `pqvolt machine rm --force` on a computer", strings.Join(last, ", "))
	case len(cannot) > 0:
		// Q15 (user ruling 2026-12-11), same rule as the CLI: only a device
		// that can open every environment the machine holds may remove it.
		plan.Reason = fmt.Sprintf("this device has no access to %s, so it cannot remove this machine: "+
			"remove it from a device or computer with access to every environment it is in", strings.Join(cannot, ", "))
	default:
		plan.CanRemove = true
	}
	plan.CanRotate = plan.CanRemove
	return plan, envs, root, nil
}

// RemoveMachinePlan returns, for the confirmation of "Remove machine", JSON
//
//	{"machine_id","hostname","envs":[{"project","env","label","last_holder","can_rotate"}],
//	 "can_remove","reason","can_rotate","rotate_reason","managed"}
//
// envs are the environments (every project of an org vault) where the machine
// has a wrap. can_remove is false (reason says why) for this device's own
// machine (selfID) and when the machine is the last one able to open an
// environment (the apps have no `--force`) or when this device has no access
// to one of the envs (Q15, as the CLI). can_rotate equals can_remove;
// rotate_reason stays empty (kept for the apps' JSON). managed
// says whether a removal without rotation is recorded as rotation pending.
// Needs no Unlock.
func (c *Client) RemoveMachinePlan(repoID, machineID, selfID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return "", err
	}
	plan, _, _, err := c.removalPlanFor(sr, repoID, machineID, selfID)
	if err != nil {
		return "", err
	}
	return jsonString(plan)
}

// RemoveMachine is `pqvolt machine rm` for one machine, in the local clone
// (Push publishes it as one commit): its machine file and its wraps in every
// environment are removed. rotate=true rotates each affected environment's
// key once (every secret re-encrypted, the new key wrapped for the remaining
// machines; clears rotation pending) and this device keeps those
// environments unlocked with the new keys. Environments not unlocked yet are
// unlocked with this device's keys (selfID, ck, and the seed in sealedBlob,
// unsealed once: one biometric prompt for all of them). rotate=false records
// a rotation-pending entry per environment (vaults this fork manages, as the
// CLI's --no-rotate); in an unsigned vault it still needs ck and s (one
// unseal: the biometric prompt) and this device's own record must hold them.
//
// Everything is computed in memory first and written as one unit; refused,
// writing nothing: see RemoveMachinePlan's can_remove / can_rotate.
func (c *Client) RemoveMachine(repoID, machineID, selfID string, rotate bool, ck ClassicalKey, s Sealer, sealedBlob []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if selfID == "" {
		return errors.New("remove machine: this device has no machine in this repo: join it first")
	}
	if err := c.sync(repoID); err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return err
	}
	plan, envs, root, err := c.removalPlanFor(sr, repoID, machineID, selfID)
	if err != nil {
		return err
	}
	if !plan.CanRemove {
		return fmt.Errorf("remove machine: %s", plan.Reason)
	}
	if rotate && !plan.CanRotate {
		return fmt.Errorf("remove machine: %s", plan.RotateReason)
	}
	if sr != nil {
		return c.removeMachineSigned(sr, envs, repoID, machineID, selfID, rotate, ck, s, sealedBlob)
	}
	ch := vaultops.Changes{Remove: []string{filepath.Join(root.MachinesDir, machineID+".json")}}
	if !rotate {
		// Like Revoke, removing a machine needs this device's keys: one
		// biometric prompt, and this device's own record must hold them
		// (review 25.4 D-M1: someone holding the unlocked phone cannot
		// remove machines from every environment without it).
		if ck == nil || s == nil {
			return errors.New("remove machine: this device's keys are required (Face ID / fingerprint) to remove a machine")
		}
		if _, err := ownRecord(root, selfID, ck, s, sealedBlob); err != nil {
			return fmt.Errorf("remove machine: %w (nothing changed)", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		for _, e := range envs {
			ch.Remove = append(ch.Remove, filepath.Join(e.v.WrappedKeysDir, e.env, machineID+".json"))
			if plan.Managed {
				ch.Pending = append(ch.Pending, vaultops.PendingRemoval{Vault: e.v, Env: e.env,
					Removal: vaultops.Removal{MachineID: machineID, RemovedAt: now, RemovedBy: selfID}})
			}
		}
		return vaultops.Apply(ch)
	}

	epoch := c.lockEpoch()
	type rotated struct {
		project, env string
		key          []byte
	}
	var news []rotated
	defer func() {
		for _, r := range news {
			clear(r.key)
		}
	}()
	var pq hybrid.PQKey
	for _, e := range envs {
		mk, _, err := c.masterKey(repoID, e.project, e.env)
		if errors.Is(err, errLocked) {
			if ck == nil || s == nil {
				return errors.New("remove machine: classical key and sealer are required to unlock " + e.label())
			}
			if pq == nil {
				seed, err := seal.UnsealSeed(s, sealedBlob)
				if err != nil {
					return fmt.Errorf("remove machine: %w", err)
				}
				pq, _, err = hybrid.NewMLKEMKeyFromSeed(seed)
				clear(seed)
				if err != nil {
					return fmt.Errorf("remove machine: %w", err)
				}
			}
			mk, err = e.v.Unwrap(e.env, selfID, ck, pq)
			if err != nil {
				return fmt.Errorf("remove machine: unlock %s: %w (nothing changed)", e.label(), err)
			}
		} else if err != nil {
			return err
		}
		newKey := make([]byte, 32)
		if _, err := rand.Read(newKey); err != nil {
			clear(mk)
			return err
		}
		p, err := e.v.PrepareRevoke(e.env, mk, newKey, selfID, []string{machineID})
		clear(mk)
		if err != nil {
			clear(newKey)
			return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
		}
		ch.Rotations = append(ch.Rotations, p)
		news = append(news, rotated{e.project, e.env, newKey})
	}
	if err := vaultops.Apply(ch); err != nil {
		return err
	}
	for i := range news {
		r := &news[i]
		if err := c.storeKey(epoch, repoID, r.project, r.env, selfID, r.key, nil); err != nil {
			c.dropKey(repoID, r.project, r.env) // the old key opens nothing now
			continue
		}
		r.key = nil // stored: owned by the Client now
	}
	return nil
}
