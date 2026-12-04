// Package vaultops implements the vault operations (list machines, wrap,
// unwrap, grant, rewrap) over a vault directory, for both v1 (RSA-OAEP) and
// v2 (hybrid) wraps. It is pure Go: no cgo, no os/exec, no prompts, no global
// state. The caller passes the machine ID and every decision.
package vaultops

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

const (
	dirPerm  = 0o755
	filePerm = 0o644
)

// Vault locates one project's view of a vault.
//
// Org vaults: MachinesDir is machines/ at the repo root, WrappedKeysDir and
// SecretsDir live under the project dir and Project is that dir's name.
// Project (.nvolt) vaults: all three live under .nvolt/ and Project is "".
// The policy file and the hybrid marker belong to MachinesDir's directory.
type Vault struct{ MachinesDir, WrappedKeysDir, SecretsDir, Project string }

func (v Vault) machinesParent() string { return filepath.Dir(v.MachinesDir) }

func (v Vault) wrapPath(env, machineID string) string {
	return filepath.Join(v.WrappedKeysDir, env, machineID+".json")
}

// ListMachines returns the machines in MachinesDir, sorted by file name. The
// hybrid marker and files that are not machines (unparsable or without an id)
// are skipped. A missing directory yields an empty list.
func (v Vault) ListMachines() ([]*types.MachineInfo, error) {
	entries, err := os.ReadDir(v.MachinesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read directory %s: %w", v.MachinesDir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []*types.MachineInfo
	for _, e := range entries {
		if e.IsDir() || model.IsMarker(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(v.MachinesDir, e.Name()))
		if err != nil {
			continue
		}
		var m types.MachineInfo
		if json.Unmarshal(b, &m) != nil || m.ID == "" {
			continue
		}
		out = append(out, &m)
	}
	return out, nil
}

func (v Vault) findMachine(id string) (*types.MachineInfo, error) {
	ms, err := v.ListMachines()
	if err != nil {
		return nil, fmt.Errorf("failed to list machines: %w", err)
	}
	for _, m := range ms {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, fmt.Errorf("machine '%s' not found in vault", id)
}

// ensureMarker writes the fail-closed marker into MachinesDir if absent.
func (v Vault) ensureMarker() error {
	p := filepath.Join(v.MachinesDir, model.MarkerFileName)
	if _, err := os.Stat(p); err == nil {
		return nil
	}
	return writeAtomic(p, []byte(model.MarkerContent))
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// writeAtomic writes via a temp file + rename, creating the parent directory.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, filePerm); err != nil {
		return fmt.Errorf("failed to write temporary file: %w", err)
	}
	if err := os.Chmod(tmp, filePerm); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("failed to rename temporary file: %w", err)
	}
	return nil
}
