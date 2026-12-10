package mobile

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Revoke removes the access of the machines in machineIDsJSON (a JSON array
// of machine IDs) to environment, in the local clone; Push publishes it as
// one commit. The machines stay registered (their machine files and access
// to other environments are untouched).
//
// rotate=true also rotates the environment's master key once: every secret
// is re-encrypted and the new key wrapped for every remaining machine, all
// computed in memory first (nothing is written on failure). This device
// keeps the environment unlocked with the new key. A rotation clears the
// environment's rotation-pending entry.
//
// rotate=false only deletes their wrap files and records a rotation-pending
// entry (see RotationPending): they can still decrypt with the old key until
// the next rotation.
//
// The environment must be unlocked (the rotation needs the key; the
// pending entry names this device's machine as remover), so apps ask for
// one biometric, call Revoke, then Push. In a signed vault the changes are
// signed (see revokeSigned). Refused, writing nothing: this
// device's own machine, a machine without access to the environment, a
// removal that would leave no registered machine with access, an empty or
// malformed list.
func (c *Client) Revoke(repoID, project, environment, machineIDsJSON string, rotate bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	if err := json.Unmarshal([]byte(machineIDsJSON), &ids); err != nil {
		return fmt.Errorf("revoke: invalid machine IDs JSON: %w", err)
	}
	if len(ids) == 0 {
		return errors.New("revoke: no machine IDs given")
	}
	seen := map[string]bool{}
	var uniq []string
	for _, id := range ids {
		if err := checkName("machine id", id); err != nil {
			return err
		}
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	sort.Strings(uniq)
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	mk, self, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	if seen[self] {
		return fmt.Errorf("revoke: this device's machine %s cannot revoke itself", self)
	}
	if err := v.CheckNoRotationLeftovers(); err != nil {
		return err
	}
	var wraps []string
	for _, id := range uniq {
		p := filepath.Join(v.WrappedKeysDir, environment, id+".json")
		if !fileExists(p) {
			return fmt.Errorf("revoke: machine %s has no access to %s", id, environment)
		}
		wraps = append(wraps, p)
	}
	if sr != nil {
		return c.revokeSigned(sr, repoID, project, environment, uniq, wraps, mk, rotate)
	}
	holders, err := v.HoldersAfter(environment, uniq)
	if err != nil {
		return err
	}
	if len(holders) == 0 {
		return fmt.Errorf("revoke: no machine would keep access to %s", environment)
	}

	if !rotate {
		ch := vaultops.Changes{Remove: wraps}
		managed, err := v.Managed()
		if err != nil {
			return err
		}
		if managed {
			now := time.Now().UTC().Truncate(time.Second)
			for _, id := range uniq {
				ch.Pending = append(ch.Pending, vaultops.PendingRemoval{Vault: v, Env: environment,
					Removal: vaultops.Removal{MachineID: id, RemovedAt: now, RemovedBy: self}})
			}
		}
		return vaultops.Apply(ch)
	}

	epoch := c.lockEpoch()
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return err
	}
	p, err := v.PrepareRevoke(environment, mk, newKey, self, uniq)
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

// revokeSigned is Revoke in a signed vault (caller holds c.mu; mk is the
// unlocked key, the caller clears it). rotate=true: Signed.PrepareRevoke
// (new key wrapped for every remaining member holding a verified wrap of
// the current key, after CheckTarget; the handover signed by the old
// environment key; their wrap files deleted), and the environment stays
// unlocked with the new key and the same signing key. rotate=false: their
// wrap files are deleted and the removal recorded in the signed
// rotation-pending/<env>.json (Signed.PendingWrite, needs the current key).
func (c *Client) revokeSigned(sr *signedRepo, repoID, project, env string, ids, wraps []string, mk []byte, rotate bool) error {
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	if !rotate {
		now := time.Now().UTC().Truncate(time.Second)
		var add []model.PendingEntry
		for _, id := range ids {
			add = append(add, model.PendingEntry{MachineID: id, RemovedAt: now, RemovedBy: by.MachineID})
		}
		w, err := sr.sv.PendingWrite(env, mk, by, add)
		if err != nil {
			return err
		}
		if err := vaultops.Apply(vaultops.Changes{Remove: wraps, Writes: []vaultops.SignedWrite{w}}); err != nil {
			return err
		}
		return sr.commit()
	}
	epoch := c.lockEpoch()
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return err
	}
	p, err := sr.sv.PrepareRevoke(env, mk, newKey, by, ids)
	if err != nil {
		clear(newKey)
		return err
	}
	if err := vaultops.Apply(vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}}); err != nil {
		clear(newKey)
		return err
	}
	if err := c.storeKey(epoch, repoID, project, env, by.MachineID, newKey, by.Key); err != nil {
		c.dropKey(repoID, project, env) // the old key opens nothing now
		return nil
	}
	// the trust store learns the new key (the handover just written)
	if again, err := c.signedFor(repoID, project); err == nil && again != nil {
		if _, err := again.sv.EnvState(env); err == nil {
			_ = again.commit()
		}
	}
	return nil
}

type removalJSON struct {
	MachineID string `json:"machine_id"`
	RemovedAt string `json:"removed_at"` // RFC 3339, UTC
	RemovedBy string `json:"removed_by"`
}

// RotationPending returns JSON {"pending": bool, "removed": [{"machine_id",
// "removed_at" (RFC 3339), "removed_by"}]}: the machines removed from
// environment without a key rotation since its last rotation, oldest first.
// They can still decrypt its secrets with the old key; Revoke with
// rotate=true (or `nvolt rotate`) clears the entry. Needs no Unlock. In a
// signed vault it reads the verified rotation-pending/<env>.json (a file
// that does not verify is an error, never an empty list).
func (c *Client) RotationPending(repoID, project, environment string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	out := struct {
		Pending bool          `json:"pending"`
		Removed []removalJSON `json:"removed"`
	}{Removed: []removalJSON{}}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return "", err
	}
	if sr != nil {
		entries, err := sr.sv.RotationPending(environment)
		if err != nil {
			return "", err
		}
		for _, r := range entries {
			out.Removed = append(out.Removed, removalJSON{MachineID: r.MachineID,
				RemovedAt: r.RemovedAt.UTC().Format(time.RFC3339), RemovedBy: r.RemovedBy})
		}
		out.Pending = len(out.Removed) > 0
		return jsonString(out)
	}
	pend, err := v.RotationPending()
	if err != nil {
		return "", err
	}
	for _, r := range pend[environment] {
		out.Removed = append(out.Removed, removalJSON{MachineID: r.MachineID,
			RemovedAt: r.RemovedAt.UTC().Format(time.RFC3339), RemovedBy: r.RemovedBy})
	}
	out.Pending = len(out.Removed) > 0
	return jsonString(out)
}
