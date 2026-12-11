package mobile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Wrap schemes reported by ListAccess.
const (
	schemeV1 = "v1" // RSA-OAEP wrap
	schemeV2 = "v2" // hybrid wrap (classical + ML-KEM)
	// schemeClassical is the classical-only version-2 wrap (classical-v1) of
	// an EC/X25519 machine without a pq block (vault policy v1).
	schemeClassical = "classical"
)

const reasonHasAccess = "has access"

type accessJSON struct {
	machineJSON
	HasAccess  bool   `json:"has_access"`
	WrapScheme string `json:"wrap_scheme"`
	// ClassicalAlg is the classical scheme of the machine's key, used by a
	// v2 grant ("rsa-oaep-sha256", "p256-ecdh", "p384-ecdh", "p521-ecdh",
	// "x25519"); "" for a key type this build does not know.
	ClassicalAlg string `json:"classical_alg"`
	CanGrant     bool   `json:"can_grant"`
	CanRewrap    bool   `json:"can_rewrap"`
	Reason       string `json:"reason"`
	// MemberStatus is the machine's status in a signed vault (member,
	// pending, not-member, removed, unverified); absent in unsigned vaults.
	MemberStatus string `json:"member_status,omitempty"`
}

// ListAccess returns, for the Grant screen, a JSON array with one entry per
// registered machine of the repo:
//
//		{"id","hostname","key_type","has_pq","code",   (as ListMachines)
//		 "has_access","wrap_scheme","classical_alg","can_grant","can_rewrap","reason"}
//
//	  - has_access: the machine has a wrap file in project/environment (wrap
//	    files of machines not registered in machines/ are ignored);
//	  - wrap_scheme: "v1" (RSA-OAEP), "v2" (hybrid) or "classical" (classical-v1:
//	    EC/X25519 without ML-KEM, vault policy v1) from that file; "" without
//	    access or when the file does not parse;
//	  - classical_alg: the machine key's classical scheme (keytype.SchemeFor
//	    of key_type: rsa-oaep-sha256, p256-ecdh, p384-ecdh, p521-ecdh, x25519),
//	    "" for an unknown key type (then can_grant is false with the reason);
//	  - can_grant: no access yet and Grant would accept the machine (the
//	    vault's preflight: policy, key type, pq block, no downgrade);
//	  - can_rewrap: has a v1 or classical wrap, has a pq block and passes the
//	    preflight, so Rewrap can replace the wrap with a v2 one;
//	  - reason: "" when can_grant; "has access" (plus the parse error for a
//	    wrap that does not parse) when granted; otherwise why Grant refuses,
//	    e.g. "machine x needs `pqvolt machine upgrade` (vault policy: hybrid)".
//
// Order: machines without access that can be granted, then the others
// without access, then the granted ones; by id within each group. Needs no
// Unlock (nothing is decrypted).
//
// Signed vault: every machine file is listed with "member_status" (member,
// pending, not-member, removed, unverified; absent in unsigned vaults);
// wrap_scheme is "v3"; can_grant is false for removed and unverified
// machines (a not-member can be granted with GrantSigned after GrantInfo:
// the grant vouches for it); a wrap that does not verify or holds an older
// key is listed as access with the reason, and can_rewrap is true for a
// member or pending member (Rewrap writes a current, signed wrap).
func (c *Client) ListAccess(repoID, project, environment string) (string, error) {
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
	var out []accessJSON
	if sr != nil {
		if out, err = signedAccess(sr.sv, environment); err != nil {
			return "", err
		}
	} else if out, err = unsignedAccess(v, environment); err != nil {
		return "", err
	}
	rank := func(a accessJSON) int {
		switch {
		case a.CanGrant:
			return 0
		case !a.HasAccess:
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})
	return jsonString(out)
}

// unsignedAccess is ListAccess's entries for an unsigned vault.
func unsignedAccess(v vaultops.Vault, environment string) ([]accessJSON, error) {
	ms, err := v.ListMachines()
	if err != nil {
		return nil, err
	}
	out := []accessJSON{}
	for _, m := range ms {
		a := accessJSON{machineJSON: newMachineJSON(m, false)}
		a.ClassicalAlg, _ = keytype.SchemeFor(a.KeyType)
		scheme, ok, perr := wrapScheme(v, environment, m.ID)
		if perr != nil && !ok {
			return nil, perr // unreadable (not just unparsable)
		}
		check := v.CheckWrappable(m)
		switch {
		case ok:
			a.HasAccess, a.WrapScheme, a.Reason = true, scheme, reasonHasAccess
			if perr != nil {
				a.Reason += " (wrap file does not parse: " + perr.Error() + ")"
			}
			a.CanRewrap = (scheme == schemeV1 || scheme == schemeClassical) && m.PQ != nil && check == nil
		case check == nil:
			a.CanGrant = true
		default:
			a.Reason = check.Error()
		}
		out = append(out, a)
	}
	return out, nil
}

// wrapScheme reads machineID's wrap file in env. ok reports whether the file
// exists; err with ok=true means it exists but does not parse.
func wrapScheme(v vaultops.Vault, env, machineID string) (scheme string, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(v.WrappedKeysDir, env, machineID+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	v1, v2, err := model.ParseWrapped(b)
	if err != nil {
		return "", true, err
	}
	switch {
	case v1 != nil:
		return schemeV1, true, nil
	case v2.IsClassical():
		return schemeClassical, true, nil
	}
	return schemeV2, true, nil
}

// Rewrap replaces machineID's v1 or classical-only wrap in environment with a v2 (hybrid) wrap
// of the same master key, in the local clone; Push publishes it. The
// environment must be unlocked. It refuses a machine without access (use
// Grant), one whose wrap is already v2 (or does not parse), and one without a
// pq block or that the vault preflight refuses. No other wrap is touched.
// (Grant stays a no-op for a machine that already has access.)
//
// Signed vault: replaces a member's or pending member's wrap that does not
// verify, holds an older key or was made for its previous keys with a
// current signed wrap (see rewrapSigned); a current wrap is refused.
func (c *Client) Rewrap(repoID, project, environment, machineID string) error {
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
	if sr != nil {
		return c.rewrapSigned(sr, repoID, project, environment, machineID)
	}
	mk, grantedBy, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	ms, err := v.ListMachines()
	if err != nil {
		return err
	}
	var m *types.MachineInfo
	for _, x := range ms {
		if x.ID == machineID {
			m = x
		}
	}
	if m == nil {
		return fmt.Errorf("machine %s not found in vault", machineID)
	}
	scheme, ok, err := wrapScheme(v, environment, machineID)
	switch {
	case !ok && err == nil:
		return fmt.Errorf("machine %s has no access to %s: use Grant", machineID, environment)
	case err != nil:
		return fmt.Errorf("rewrap %s: %w", machineID, err)
	case scheme != schemeV1 && scheme != schemeClassical:
		return fmt.Errorf("machine %s already has a v2 wrap in %s", machineID, environment)
	case m.PQ == nil:
		return fmt.Errorf("machine %s needs `pqvolt machine upgrade` before its wrap can become v2", machineID)
	}
	return v.WrapFor(m, environment, mk, grantedBy)
}
