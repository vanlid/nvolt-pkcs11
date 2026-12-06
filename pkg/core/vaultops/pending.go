package vaultops

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/iluxav/nvolt/pkg/core/model"
)

// PendingFileName records, per project, environments where machines were
// removed without a key rotation. It lives next to keyinfo.json (org vault:
// <project>/.rotation-pending.json; project vault:
// .nvolt/.rotation-pending.json), outside machines/, secrets/ and
// wrapped_keys/, the only directories upstream nvolt lists, so upstream
// never reads it.
const PendingFileName = ".rotation-pending.json"

// Removal is one machine removed without rotating the environment's key.
// Until the next rotation it can still decrypt the environment's secrets
// with a copy of the old master key.
type Removal struct {
	MachineID string    `json:"machine_id"`
	RemovedAt time.Time `json:"removed_at"`
	RemovedBy string    `json:"removed_by"`
}

// PendingRemoval adds a Removal to Env's rotation-pending entry in Vault.
type PendingRemoval struct {
	Vault   Vault
	Env     string
	Removal Removal
}

// pendingFile is the on-disk format of PendingFileName.
type pendingFile struct {
	Version      int                  `json:"version"`
	Environments map[string][]Removal `json:"environments"`
}

// PendingPath returns the path of the project's rotation-pending file.
func (v Vault) PendingPath() string {
	return filepath.Join(filepath.Dir(v.SecretsDir), PendingFileName)
}

// RotationPending returns, per environment, the machines removed since its
// last rotation (empty map when none). A rotation of the environment
// (PrepareRotate/PrepareRevoke + Apply) clears its entry.
func (v Vault) RotationPending() (map[string][]Removal, error) {
	pf, _, err := v.readPending()
	if err != nil {
		return nil, err
	}
	return pf.Environments, nil
}

func (v Vault) readPending() (pendingFile, []byte, error) {
	pf := pendingFile{Version: 1, Environments: map[string][]Removal{}}
	b, err := os.ReadFile(v.PendingPath())
	if errors.Is(err, os.ErrNotExist) {
		return pf, nil, nil
	}
	if err != nil {
		return pf, nil, fmt.Errorf("failed to read %s: %w", v.PendingPath(), err)
	}
	if err := json.Unmarshal(b, &pf); err != nil {
		return pf, nil, fmt.Errorf("failed to parse %s: %w", v.PendingPath(), err)
	}
	if pf.Environments == nil {
		pf.Environments = map[string][]Removal{}
	}
	for env, rs := range pf.Environments {
		if len(rs) == 0 {
			delete(pf.Environments, env)
		}
	}
	return pf, b, nil
}

// nextPending returns the write that drops cleared envs from the pending
// file and appends add; changed is false when the file stays as it is. An
// empty result deletes the file.
func nextPending(v Vault, cleared []string, add map[string][]Removal) (fileWrite, bool, error) {
	pf, old, err := v.readPending()
	if err != nil {
		return fileWrite{}, false, err
	}
	w := fileWrite{path: v.PendingPath(), old: old, existed: old != nil}
	changed := false
	for _, env := range cleared {
		if _, ok := pf.Environments[env]; ok {
			delete(pf.Environments, env)
			changed = true
		}
	}
	envs := make([]string, 0, len(add))
	for env := range add {
		envs = append(envs, env)
	}
	sort.Strings(envs)
	for _, env := range envs {
		pf.Environments[env] = append(pf.Environments[env], add[env]...)
		changed = true
	}
	if !changed {
		return w, false, nil
	}
	if len(pf.Environments) == 0 {
		if !w.existed {
			return w, false, nil
		}
		w.remove = true
		return w, true, nil
	}
	pf.Version = 1
	if w.data, err = json.MarshalIndent(&pf, "", "  "); err != nil {
		return w, false, err
	}
	return w, true, nil
}

// HoldersAfter lists the registered machines (sorted) that still have a wrap
// file in env they can open once the machines in remove are gone. Empty
// means nobody could decrypt env any more. A v1 or classical-v1 wrap that
// Unwrap would refuse (policy hybrid, or a pq machine in a marker vault; rc2
// item 25) does not count: its holder cannot open the environment.
func (v Vault) HoldersAfter(env string, remove []string) ([]string, error) {
	schemes, err := v.WrapSchemes(env)
	if err != nil {
		return nil, err
	}
	ms, err := v.ListMachines()
	if err != nil {
		return nil, err
	}
	gone := map[string]bool{}
	for _, id := range remove {
		gone[id] = true
	}
	var out []string
	for _, m := range ms {
		sch, ok := schemes[m.ID]
		if !ok || gone[m.ID] {
			continue
		}
		if sch != WrapSchemeHybrid {
			scheme := "v1"
			if sch == WrapSchemeClassical {
				scheme = model.SchemeClassical
			}
			if err := v.checkHybridRequired(env, m.ID, scheme, nil); err != nil {
				if errors.Is(err, ErrNonHybridWrap) {
					continue
				}
				return nil, err
			}
		}
		out = append(out, m.ID)
	}
	sort.Strings(out)
	return out, nil
}

// Managed reports whether this fork manages the vault: it has the hybrid
// marker, a policy file, or a machine with a pq block. Only such vaults get
// a rotation-pending file (upstream-only vaults stay untouched).
func (v Vault) Managed() (bool, error) {
	if v.hasMarker() || exists(filepath.Join(v.machinesParent(), model.PolicyFileName)) {
		return true, nil
	}
	ms, err := v.ListMachines()
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		if m.PQ != nil {
			return true, nil
		}
	}
	return false, nil
}
