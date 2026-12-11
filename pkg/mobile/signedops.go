package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

// Signed-vault variants of the exported operations (release 1.0.25.3). The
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
		j := newMachineJSON(m.Info, true)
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
		a := accessJSON{machineJSON: newMachineJSON(m.Info, true), MemberStatus: st}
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

// writeSigner is the unlocked signing key of env for a signed write. A
// machine unlocked without one gets the pending text when it is a pending
// member (a member must vouch first), else errSignerMissing.
func (c *Client) writeSigner(sr *signedRepo, repoID, project, env string) (vaultops.Signer, error) {
	by, err := c.signerFor(repoID, project, env)
	if errors.Is(err, errSignerMissing) && sr.sv.State.StatusOf(by.MachineID) == members.StatusPending {
		return by, members.Unverified("signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", by.MachineID, by.MachineID)
	}
	return by, err
}

// applySigned writes signed files (vaultops.Apply) and saves what the call
// verified into the trust store.
func applySigned(sr *signedRepo, ws ...vaultops.SignedWrite) error {
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		return err
	}
	return sr.commit()
}

// putSigned is Put in a signed vault: a version-3 secret signed by this
// device and the environment key (Signed.PutSecret).
func (c *Client) putSigned(sr *signedRepo, repoID, project, env, key, value string) error {
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return err
	}
	defer clear(mk)
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	w, err := sr.sv.PutSecret(env, key, value, mk, by)
	if err != nil {
		return err
	}
	return applySigned(sr, w)
}

// grantSigned is Grant in a signed vault (Signed.Grant: version-3 wrap,
// CheckTarget). Without allowVouch only members and pending members are
// granted; a machine that is not a member yet is refused with the core's
// "not a member" text.
func (c *Client) grantSigned(sr *signedRepo, repoID, project, env, machineID string, allowVouch bool, code string) error {
	if !allowVouch {
		switch sr.sv.State.StatusOf(machineID) {
		case members.StatusMember, members.StatusPending, members.StatusRemoved:
		default:
			if _, err := sr.sv.CheckTarget(machineID); err != nil {
				return err
			}
		}
	}
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return err
	}
	defer clear(mk)
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	ws, _, err := sr.sv.Grant(env, machineID, mk, by, code)
	if err != nil {
		return err
	}
	return applySigned(sr, ws...)
}

// GrantSigned is Grant with an explicit vouch: allowVouch true (after the
// app showed GrantInfo and the user confirmed) lets the grant of a machine
// that is not a member yet write the vouch record for its signing key
// (spec 4: the first grant vouches). allowVouch false is Grant. A removed
// machine is refused (re-admission is CLI-only in 25.4: `pqvolt machine
// grant <id> --readmit`). In an unsigned vault it is Grant.
//
// code is the machine code the user confirmed on the device (GrantInfo's
// "code", compared with the device's own machine QR or screen; review 25.4
// A2/C-M2). A vouch is written only when it is the v2 code of the machine
// file present at the time of the write, after any sync: a file that
// changed since the confirmation is refused (vaultops.ErrApproval). It is
// ignored when no vouch is needed.
func (c *Client) GrantSigned(repoID, project, environment, machineID string, allowVouch bool, code string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkName("machine id", machineID); err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	if sr == nil {
		return c.grantUnsigned(v, repoID, project, environment, machineID)
	}
	return c.grantSigned(sr, repoID, project, environment, machineID, allowVouch, code)
}

type grantInfoJSON struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Status      string `json:"status"`
	NeedsVouch  bool   `json:"needs_vouch"`
	Readmit     bool   `json:"readmit"`
	SigningFP   string `json:"signing_fp"`
	PublicKeyFP string `json:"public_key_fp"`
	PQFP        string `json:"pq_fp"`
	// Code is the record's approval code (signed vaults: v2, covering
	// signing_fp too): the device must show the same code (OwnMachine) and
	// the app passes it to GrantSigned / Vouch.
	Code string `json:"code"`
}

// GrantInfo describes machineID for the grant confirmation, as JSON
// {"id", "hostname", "status", "needs_vouch": bool, "readmit": bool,
// "signing_fp", "public_key_fp", "pq_fp", "code"}: status as ListMachines;
// needs_vouch when a grant would vouch for the machine (not a member yet,
// its machine file verifies): the app shows the fingerprints and asks before
// calling GrantSigned with allowVouch true; readmit for a removed machine
// (re-admission is CLI-only in 25.4); the fingerprints are those of the keys
// its machine file publishes (signing_fp the key a vouch would pin; "" when
// the file has none). Unsigned vault: status "", no vouch. No unlock needed.
func (c *Client) GrantInfo(repoID, machineID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkName("machine id", machineID); err != nil {
		return "", err
	}
	v, _, err := c.vaultFor(repoID, "")
	if err != nil {
		return "", err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return "", err
	}
	out := grantInfoJSON{ID: machineID}
	if sr == nil {
		ms, err := v.ListMachines()
		if err != nil {
			return "", err
		}
		for _, m := range ms {
			if m.ID == machineID {
				out.Hostname, out.PublicKeyFP = m.Hostname, m.Fingerprint
				if m.PQ != nil {
					out.PQFP = m.PQ.Fingerprint
				}
				out.Code, _ = vaultops.MachineCode(m)
				return jsonString(out)
			}
		}
		return "", fmt.Errorf("machine %s not found in vault", machineID)
	}
	ms, err := sr.sv.Machines()
	if err != nil {
		return "", err
	}
	for _, m := range ms {
		if m.Info.ID != machineID {
			continue
		}
		out.Hostname, out.Status = m.Info.Hostname, statusLabel(m)
		out.NeedsVouch = out.Status == statusNotMember
		out.Readmit = out.Status == statusRemoved
		if m.Problem == "" {
			if cfp, pqfp, err := members.KeyFingerprints(m.Info); err == nil {
				out.PublicKeyFP, out.PQFP = cfp, pqfp
			}
			if m.Info.Signing != nil {
				out.SigningFP = m.Info.Signing.Fingerprint
			}
			out.Code, _ = vaultops.ApprovalCode(m.Info, true)
		}
		return jsonString(out)
	}
	return "", fmt.Errorf("machine %s not found in vault", machineID)
}

// anySigner returns a signing key of any unlocked environment of repoID
// (Vouch is vault-wide): errLocked when none is unlocked.
func (c *Client) anySigner(repoID string) (vaultops.Signer, error) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	var keys []string
	for k := range c.keys {
		if strings.HasPrefix(k, repoID+"\x00") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return vaultops.Signer{}, errLocked
	}
	sort.Strings(keys)
	for _, k := range keys {
		if u := c.keys[k]; u.signer != nil {
			return vaultops.Signer{MachineID: u.machineID, Key: u.signer}, nil
		}
	}
	return vaultops.Signer{MachineID: c.keys[keys[0]].machineID}, errSignerMissing
}

// Vouch vouches for machineID's signing key (a pending member after the
// vault was switched to signed, or a machine that is not a member yet),
// after the app showed GrantInfo and the user confirmed: it writes the
// vouch record (Signed.PrepareVouch) in the local clone; Push publishes it.
// It needs any unlocked environment of the repo (for this device's signing
// key), else "environment is locked". Signed vaults only. code is the
// machine code the user confirmed on the device (GrantInfo "code"); it must
// be the v2 code of the machine file present now (vaultops.ErrApproval).
func (c *Client) Vouch(repoID, machineID, code string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkName("machine id", machineID); err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return err
	}
	if sr == nil {
		return errors.New("vouch: only signed vaults have members")
	}
	by, err := c.anySigner(repoID)
	if errors.Is(err, errSignerMissing) && sr.sv.State.StatusOf(by.MachineID) == members.StatusPending {
		return members.Unverified("signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", by.MachineID, by.MachineID)
	}
	if err != nil {
		return err
	}
	w, err := sr.sv.PrepareVouch(machineID, by, code)
	if err != nil {
		return err
	}
	return applySigned(sr, w)
}

// rewrapSigned is Rewrap in a signed vault: machineID (a member or pending
// member with a wrap file) gets a current, signed version-3 wrap
// (Signed.Grant after CheckTarget) in place of a wrap that does not verify,
// holds an older key or was made for its previous keys.
func (c *Client) rewrapSigned(sr *signedRepo, repoID, project, env, machineID string) error {
	if !fileExists(filepath.Join(sr.sv.WrappedKeysDir, env, machineID+".json")) {
		return fmt.Errorf("machine %s has no access to %s: use Grant", machineID, env)
	}
	if _, err := sr.sv.CheckTarget(machineID); err != nil {
		return err
	}
	mk, _, err := c.masterKey(repoID, project, env)
	if err != nil {
		return err
	}
	defer clear(mk)
	by, err := c.writeSigner(sr, repoID, project, env)
	if err != nil {
		return err
	}
	ws, _, err := sr.sv.Grant(env, machineID, mk, by)
	if err != nil {
		return err
	}
	if len(ws) == 0 {
		return fmt.Errorf("machine %s already has a current wrap in %s", machineID, env)
	}
	return applySigned(sr, ws...)
}
