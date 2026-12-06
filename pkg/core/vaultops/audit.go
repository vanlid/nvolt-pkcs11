package vaultops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// envs lists the environment directories under WrappedKeysDir, sorted. A
// missing directory yields none.
func (v Vault) envs() ([]string, error) {
	entries, err := os.ReadDir(v.WrappedKeysDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read directory %s: %w", v.WrappedKeysDir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// Wrap schemes reported by WrapSchemes.
const (
	WrapSchemeV1        = "v1"        // upstream RSA-OAEP wrap
	WrapSchemeHybrid    = "hybrid"    // version 2, hybrid-v1
	WrapSchemeClassical = "classical" // version 2, classical-v1 (EC/X25519 without ML-KEM)
)

// WrapVersions returns the file version (1 or 2) of every wrap file in env,
// keyed by machine ID (the file name). Both hybrid and classical-v1 wraps are
// version 2; use WrapSchemes to tell them apart. A missing env yields an
// empty map; a file that does not parse as a wrap is an error.
func (v Vault) WrapVersions(env string) (map[string]int, error) {
	schemes, err := v.WrapSchemes(env)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for id, s := range schemes {
		out[id] = 2
		if s == WrapSchemeV1 {
			out[id] = 1
		}
	}
	return out, nil
}

// WrapSchemes returns WrapSchemeV1, WrapSchemeHybrid or WrapSchemeClassical
// for every wrap file in env, keyed by machine ID. Same errors as WrapVersions.
func (v Vault) WrapSchemes(env string) (map[string]string, error) {
	dir := filepath.Join(v.WrappedKeysDir, env)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read directory %s: %w", dir, err)
	}
	out := map[string]string{}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || id == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("failed to read wrapped key %s/%s: %w", env, e.Name(), err)
		}
		w1, w2, err := model.ParseWrapped(b)
		if err != nil {
			return nil, fmt.Errorf("wrapped key %s/%s: %w", env, e.Name(), err)
		}
		switch {
		case w1 != nil:
			out[id] = WrapSchemeV1
		case w2.IsClassical():
			out[id] = WrapSchemeClassical
		default:
			out[id] = WrapSchemeHybrid
		}
	}
	return out, nil
}

// FindingKind classifies an Audit finding.
type FindingKind string

const (
	// FindingV1WrapForPQMachine: a machine with a pq block holds a v1 wrap
	// (written by an old binary, or before its upgrade): a downgrade.
	FindingV1WrapForPQMachine FindingKind = "v1-wrap-for-pq-machine"
	// FindingV1WrapUnderHybridPolicy: a v1 wrap exists although the vault
	// policy is hybrid.
	FindingV1WrapUnderHybridPolicy FindingKind = "v1-wrap-under-hybrid-policy"
	// FindingMarkerWithPQLessMachine: the vault carries the hybrid marker, the
	// policy is still v1 and this machine has no pq block.
	FindingMarkerWithPQLessMachine FindingKind = "marker-with-v1-policy-and-pq-less-machine"
	// FindingClassicalWrapForPQMachine: a machine with a pq block holds a
	// classical-v1 wrap (granted before its upgrade): not yet hybrid.
	FindingClassicalWrapForPQMachine FindingKind = "classical-wrap-for-pq-machine"
	// FindingClassicalWrapUnderHybridPolicy: a classical-v1 wrap exists
	// although the vault policy is hybrid (still readable; rewrap after
	// `machine upgrade`, or revoke).
	FindingClassicalWrapUnderHybridPolicy FindingKind = "classical-wrap-under-hybrid-policy"
	// FindingUnreadableWrap: an env could not be scanned (unreadable or
	// unparsable wrap file); Message holds the error.
	FindingUnreadableWrap FindingKind = "unreadable-wrap"
)

// Finding is one Audit result. Env is empty for vault-wide findings.
type Finding struct {
	Kind      FindingKind
	Env       string
	MachineID string
	Message   string
}

// Audit inspects the vault for states a new binary should report (it prints
// nothing and changes nothing): v1 wraps for pq machines, v1 wraps under
// policy hybrid, and a marker vault whose policy is v1 while some machines
// have no pq block. Findings are sorted by env, then machine ID, then kind.
func (v Vault) Audit() ([]Finding, error) {
	ms, err := v.ListMachines()
	if err != nil {
		return nil, err
	}
	pol, err := model.LoadPolicy(v.machinesParent())
	if err != nil {
		return nil, err
	}
	byID := map[string]*types.MachineInfo{}
	for _, m := range ms {
		byID[m.ID] = m
	}
	envs, err := v.envs()
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, env := range envs {
		schemes, err := v.WrapSchemes(env)
		if err != nil {
			out = append(out, Finding{Kind: FindingUnreadableWrap, Env: env, Message: err.Error()})
			continue
		}
		for id, sch := range schemes {
			if sch == WrapSchemeClassical {
				if m := byID[id]; pqRequired(m) {
					out = append(out, Finding{Kind: FindingClassicalWrapForPQMachine, Env: env, MachineID: id,
						Message: fmt.Sprintf("machine %s has a pq key but a classical-only wrap in %s", id, env)})
				}
				if pol.MinScheme == "hybrid" {
					out = append(out, Finding{Kind: FindingClassicalWrapUnderHybridPolicy, Env: env, MachineID: id,
						Message: fmt.Sprintf("classical-only wrap for %s in %s although the vault policy is hybrid", id, env)})
				}
				continue
			}
			if sch != WrapSchemeV1 {
				continue
			}
			if m := byID[id]; pqRequired(m) {
				out = append(out, Finding{Kind: FindingV1WrapForPQMachine, Env: env, MachineID: id,
					Message: fmt.Sprintf("machine %s has a pq key but a v1 (RSA-only) wrap in %s", id, env)})
			}
			if pol.MinScheme == "hybrid" {
				out = append(out, Finding{Kind: FindingV1WrapUnderHybridPolicy, Env: env, MachineID: id,
					Message: fmt.Sprintf("v1 wrap for %s in %s although the vault policy is hybrid", id, env)})
			}
		}
	}
	if v.hasMarker() && pol.MinScheme != "hybrid" {
		for _, m := range ms {
			if m.PQ == nil && !isSecureEnclave(m) {
				out = append(out, Finding{Kind: FindingMarkerWithPQLessMachine, MachineID: m.ID,
					Message: fmt.Sprintf("vault holds hybrid machines but policy is v1 and %s has no pq key", m.ID)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Env != b.Env {
			return a.Env < b.Env
		}
		if a.MachineID != b.MachineID {
			return a.MachineID < b.MachineID
		}
		return a.Kind < b.Kind
	})
	return out, nil
}
