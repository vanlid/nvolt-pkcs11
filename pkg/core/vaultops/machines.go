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
	"strings"

	"github.com/iluxav/nvolt/pkg/core/atomicfile"
	"github.com/iluxav/nvolt/pkg/core/machineid"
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
// Project (.nvolt) vaults: all three live under .nvolt/.nvolt/ as the CLI
// writes them (or .nvolt/, an older layout the apps still read; see
// pkg/mobile projectRoot) and Project is "".
// The policy file and the hybrid marker belong to MachinesDir's directory.
type Vault struct{ MachinesDir, WrappedKeysDir, SecretsDir, Project string }

func (v Vault) machinesParent() string { return filepath.Dir(v.MachinesDir) }

func (v Vault) wrapPath(env, machineID string) string {
	return filepath.Join(v.WrappedKeysDir, env, machineID+".json")
}

// ListMachines returns the machines in MachinesDir, sorted by file name. The
// hybrid and signed markers and files that are not machines (unparsable or without an id)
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
		if e.IsDir() || model.IsAnyMarker(e.Name()) {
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
		// Machine IDs name files (wrapped_keys/<env>/<id>.json, machines/
		// <id>.json): an ID with path separators, ".." or control characters
		// could make a writer touch files outside the vault. Fail closed
		// (rc2 item 25 F; only a malicious or broken vault writer makes one).
		if err := machineid.Validate(m.ID); err != nil {
			return nil, fmt.Errorf("machine file %s: %w; fix or remove that file", e.Name(), err)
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

// EnsureMarker writes the fail-closed marker into machinesDir if absent
// (atomically). The marker content depends on the vault layout: a machines/
// directory inside ".nvolt" is a project vault, anything else an org vault
// (see model.MarkerContent).
func EnsureMarker(machinesDir string) error {
	p := filepath.Join(machinesDir, model.MarkerFileName)
	if exists(p) {
		return nil
	}
	return writeAtomic(p, model.MarkerContent(isProjectVault(machinesDir)))
}

// EnsureSignedMarker writes both fail-closed markers into machinesDir if
// absent: the hybrid marker first, then the signed marker (release 1.0.25.3).
func EnsureSignedMarker(machinesDir string) error {
	if err := EnsureMarker(machinesDir); err != nil {
		return err
	}
	p := filepath.Join(machinesDir, model.SignedMarkerFileName)
	if exists(p) {
		return nil
	}
	return writeAtomic(p, model.SignedMarkerContent(isProjectVault(machinesDir)))
}

func isProjectVault(machinesDir string) bool {
	return filepath.Base(filepath.Dir(filepath.Clean(machinesDir))) == ".nvolt"
}

func (v Vault) ensureMarker() error { return EnsureMarker(v.MachinesDir) }

func (v Vault) hasMarker() bool { return exists(filepath.Join(v.MachinesDir, model.MarkerFileName)) }

// NeedsMarker reports whether adding m makes a vault v2-era: a pq block or a
// non-RSA (p256, p384, or any other non-empty non-"rsa") key type. Old
// binaries would read an EC machine's public key as RSA and fail confusingly,
// so the marker makes them fail closed with the upgrade message first.
func NeedsMarker(m *types.MachineInfo) bool {
	return m != nil && (m.PQ != nil || (m.KeyType != "" && m.KeyType != "rsa"))
}

// AddMachine writes machines/<id>.json (refusing an existing one). For a
// v2-era machine (NeedsMarker) the fail-closed marker is written first, so old
// binaries never see the new machine without it.
func (v Vault) AddMachine(m *types.MachineInfo) error {
	if m == nil || m.ID == "" {
		return errors.New("add machine: machine without id")
	}
	if strings.ContainsAny(m.ID, `/\`) || m.ID == "." || m.ID == ".." {
		return fmt.Errorf("add machine: invalid machine id %q", m.ID)
	}
	p := filepath.Join(v.MachinesDir, m.ID+".json")
	if model.IsAnyMarker(p) {
		return fmt.Errorf("add machine: invalid machine id %q", m.ID)
	}
	if exists(p) {
		return fmt.Errorf("machine %s already exists in vault", m.ID)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal machine info: %w", err)
	}
	if NeedsMarker(m) {
		if err := EnsureMarker(v.MachinesDir); err != nil {
			return fmt.Errorf("failed to write hybrid marker: %w", err)
		}
	}
	if err := writeAtomic(p, data); err != nil {
		return fmt.Errorf("failed to write machine info: %w", err)
	}
	return nil
}

// ProjectFromPaths derives the project name that binds v2 wraps from a vault's
// machines/ and secrets/ directories: the project dir name in org vaults,
// where secrets/ sits under <project>/ next to the root machines/, and "" in
// project (.nvolt) vaults, where both share one directory.
func ProjectFromPaths(machinesDir, secretsDir string) string {
	projDir := filepath.Dir(secretsDir)
	if projDir == filepath.Dir(machinesDir) {
		return ""
	}
	return filepath.Base(projDir)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// writeAtomic writes via a unique temp file (fsynced) + rename + directory
// fsync, creating the parent directory (pkg/core/atomicfile).
func writeAtomic(path string, data []byte) error {
	return atomicfile.Write(path, data, filePerm, dirPerm)
}
