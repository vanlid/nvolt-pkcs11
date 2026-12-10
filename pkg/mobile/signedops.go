package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Signed-vault variants of the exported operations (release 1.0.25.4). The
// exported methods keep their gomobile signatures and call these for signed
// vaults; unsigned vaults never reach this file.

// schemeV3 is a signed vault's wrap (version 3: key ID, signatures).
const schemeV3 = "v3"

type keyStatusJSON struct {
	Name     string `json:"name"`
	Verified bool   `json:"verified"`
	Problem  string `json:"problem"`
}

// ListKeysStatus returns the secret names of environment with their
// verification status, as JSON [{"name": "", "verified": bool, "problem":
// ""}], sorted by name. In a signed vault every secret file is checked with
// public keys only (the member signature and the environment signature; no
// unlock needed): a file that fails is listed with verified false and the
// reason, instead of failing the list (spec 6: listing screens show
// "unverified"). Reveal still refuses such a file. In an unsigned vault
// there is nothing to verify: every entry has verified true and no problem.
func (c *Client) ListKeysStatus(repoID, project, environment string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return "", err
	}
	es, err := os.ReadDir(filepath.Join(v.SecretsDir, environment))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	out := []keyStatusJSON{}
	for _, e := range es {
		name, ok := strings.CutSuffix(e.Name(), secretSuffix)
		if e.IsDir() || !ok {
			continue
		}
		k := keyStatusJSON{Name: name, Verified: true}
		if sr != nil {
			if err := sr.sv.VerifyFile(filepath.Join(v.SecretsDir, environment, e.Name())); err != nil {
				k.Verified, k.Problem = false, err.Error()
			}
		}
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if sr != nil {
		if err := sr.commit(); err != nil {
			return "", err
		}
	}
	return jsonString(out)
}

// signedMachines is ListMachines for a signed vault: every machine file,
// with its membership status, and the reason when it does not verify.
func signedMachines(sv *vaultops.Signed) ([]machineJSON, error) {
	ms, err := sv.Machines()
	if err != nil {
		return nil, err
	}
	out := []machineJSON{}
	for _, m := range ms {
		j := newMachineJSON(m.Info)
		j.Status, j.Problem = statusLabel(m), m.Problem
		out = append(out, j)
	}
	return out, nil
}

// signedWrapState reads machineID's wrap in env of a signed vault: exists,
// and problem ("" when it verifies and holds the current key for the
// machine's current keys; else why not).
func signedWrapState(sv *vaultops.Signed, env, machineID string, m vaultops.MachineStatus) (exists bool, problem string, err error) {
	p := filepath.Join(sv.WrappedKeysDir, env, machineID+".json")
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	if err := sv.VerifyFile(p); err != nil {
		return true, err.Error(), nil
	}
	content, err := signedfile.Content(data)
	if err != nil {
		return true, err.Error(), nil
	}
	var w model.WrappedKeyV2
	if err := json.NewDecoder(bytes.NewReader(content)).Decode(&w); err != nil {
		return true, err.Error(), nil
	}
	es, err := sv.EnvState(env)
	if err != nil {
		return true, err.Error(), nil
	}
	if w.KeyID != es.KeyID {
		return true, "wrap holds an older key", nil
	}
	if m.Problem == "" {
		if cfp, pqfp, err := members.KeyFingerprints(m.Info); err == nil &&
			(w.Classical.PublicKeyFingerprint != cfp || w.PQ.PublicKeyFingerprint != pqfp) {
			return true, "wrap was made for the machine's previous keys", nil
		}
	}
	return true, "", nil
}

// signedAccess is ListAccess for a signed vault (see ListAccess).
func signedAccess(sv *vaultops.Signed, env string) ([]accessJSON, error) {
	ms, err := sv.Machines()
	if err != nil {
		return nil, err
	}
	out := []accessJSON{}
	for _, m := range ms {
		st := statusLabel(m)
		a := accessJSON{machineJSON: newMachineJSON(m.Info), MemberStatus: st}
		a.ClassicalAlg, _ = keytype.SchemeFor(a.KeyType)
		exists, problem, err := signedWrapState(sv, env, m.Info.ID, m)
		if err != nil {
			return nil, err
		}
		// what a grant or rewrap would say about the machine
		var check error
		switch st {
		case statusMember, statusPending:
			_, check = sv.CheckTarget(m.Info.ID)
		case statusNotMember:
			check = sv.CheckWrappable(m.Info)
		case statusUnverified:
			check = errors.New(m.Problem)
		default: // removed
			_, check = sv.CheckTarget(m.Info.ID)
		}
		switch {
		case exists:
			a.HasAccess, a.WrapScheme, a.Reason = true, schemeV3, reasonHasAccess
			if problem != "" {
				a.Reason += " (" + problem + ")"
				a.CanRewrap = check == nil && (st == statusMember || st == statusPending)
			}
		case check == nil:
			a.CanGrant = true
		default:
			a.Reason = check.Error()
		}
		out = append(out, a)
	}
	return out, nil
}
