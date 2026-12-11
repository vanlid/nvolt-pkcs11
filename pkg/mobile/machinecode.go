package mobile

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytags"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Machine QR for approving (25.3). Git stays the transport: Join writes
// machines/<id>.json, Grant writes the wraps. The QR is an optional verify
// step: the device being approved shows its own machine QR (OwnMachine), the
// approving device scans it (ParseMachineLink), looks the ID up in its pulled
// copy (ListAccess "code") and offers Grant only when the codes are equal.
// Without a camera the same code is compared as text (NormalizeMachineCode).
//
// Approve flow for the apps:
//
//	m := ParseMachineLink(scanned)            // {"id","code"}; error otherwise
//	row := ListAccess(...) entry with id m.id // "code" from the record's keys
//	row.code != "" && row.code == m.code      // then offer Grant(row.id)

// NormalizeMachineCode returns the canonical form ("XXXX-XXXX-XXXX-XXXX-XXXX")
// of a typed machine code: case, spaces and dashes do not matter, and O, I, L
// read as 0, 1, 1. Errors never echo the input.
func NormalizeMachineCode(code string) (string, error) {
	return hybrid.ParseMachineCode(code)
}

// ParseMachineLink strictly parses a scanned machine QR
// (nvolt://machine?id=<id>&fp=<code>[&vault=<vault ID>]) and returns JSON
// {"id","code"} plus "vault_id" when present (a signed vault ID, not
// acted on). A repo link or anything else is an error.
func ParseMachineLink(uri string) (string, error) {
	m, err := link.ParseMachine(uri)
	if err != nil {
		return "", err
	}
	return jsonString(m)
}

// BuildMachineLink returns the machine QR payload for machineID and code,
// built by the same function as `pqvolt machine show --qr` (link.EncodeMachine).
func BuildMachineLink(machineID, code string) (string, error) {
	return link.EncodeMachine(link.Machine{ID: machineID, Code: code})
}

type ownMachineJSON struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	Link      string `json:"link"`
	InVault   bool   `json:"in_vault"`
	VaultCode string `json:"vault_code"`
	// Signed vaults only (absent otherwise): the fingerprint of this
	// device's own signing key (its local seed copy, opened with its own
	// keys) and of the signing key its machine file in the vault publishes.
	// A member vouching for this device compares signing_fp with what its
	// grant confirmation shows; they differ from each other when someone
	// replaced the signing block in git.
	SigningFP      string `json:"signing_fp,omitempty"`
	VaultSigningFP string `json:"vault_signing_fp,omitempty"`
	// Signed vaults only (review 25.4 A2, D-M3): code is the v2 code over
	// this device's own signing key when it has one. signing is "ok" (the
	// vault file publishes this device's own signing key), "mismatch" (it
	// publishes another one), "not-in-vault" (it publishes none), "none"
	// (this device has no local signing key: no local copy) or
	// "unreadable" (the local copy does not open); warning explains any
	// state but "ok". A member must not vouch unless signing is "ok".
	Signing string `json:"signing,omitempty"`
	Warning string `json:"warning,omitempty"`
	// Tags are this device's protection tags from its own sealer (never
	// from the record): ["hw","pq:strongbox"] (Android), ["hw","pq:keychain"]
	// (iPhone/iPad).
	Tags []string `json:"tags"`
}

// OwnMachine returns this device's machine QR for repoID as JSON
//
//	{"id","code","link","in_vault","vault_code","tags"}
//
// code is computed from the device's OWN keys: ck's public key and the ML-KEM
// key derived from the sealed seed (unsealing it with s, which may show the
// biometric prompt), never from the vault's record, so a record planted or
// changed in git cannot change what this device shows. link is the QR
// payload (BuildMachineLink). in_vault says whether the local clone lists
// machineID; vault_code is that record's code ("" when not listed or its keys
// do not decode). vault_code != code means the record in git is not this
// device's keys: approving it would fail the other device's comparison, as
// it should. A record under machineID with another classical key is an error
// (machineID is not this device's ID).
func (c *Client) OwnMachine(repoID, machineID string, ck ClassicalKey, s Sealer, sealedBlob []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ck == nil || s == nil {
		return "", errors.New("machine QR: classical key and sealer are required")
	}
	if err := checkName("machine id", machineID); err != nil {
		return "", err
	}
	if err := link.CheckMachineID(machineID); err != nil {
		return "", err
	}
	v, _, err := c.vaultFor(repoID, "")
	if err != nil {
		return "", err
	}
	der, err := ck.PublicDER()
	if err != nil {
		return "", fmt.Errorf("machine QR: public key: %w", err)
	}
	seed, err := seal.UnsealSeed(s, sealedBlob)
	if err != nil {
		return "", fmt.Errorf("machine QR: %w", err)
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	clear(seed)
	if err != nil {
		return "", fmt.Errorf("machine QR: %w", err)
	}
	code, err := hybrid.MachineCode(der, model.AlgMLKEM, ek)
	if err != nil {
		return "", err
	}
	out := ownMachineJSON{ID: machineID, Code: code,
		Tags: keytags.RecordTags(&types.MachineInfo{PQ: &types.PQInfo{Sealer: s.Name()}})}
	signed := vaultops.IsSigned(v)
	ms, err := v.ListMachines()
	if err != nil {
		return "", err
	}
	for _, m := range ms {
		if m.ID != machineID {
			continue
		}
		if blk, _ := pem.Decode([]byte(m.PublicKey)); blk == nil || !bytes.Equal(blk.Bytes, der) {
			return "", fmt.Errorf("machine %s in the vault has another device key: it is not this device", machineID)
		}
		out.InVault = true
		out.VaultCode, _ = vaultops.ApprovalCode(m, signed)
		if m.Signing != nil {
			out.VaultSigningFP = m.Signing.Fingerprint
		}
	}
	if signed {
		own, state := c.ownSigningKey(repoID, machineID, ck, pq)
		out.Signing = state
		if own != nil {
			out.SigningFP = own.Fingerprint()
			// The code over this device's own keys, never the record's.
			self := &types.MachineInfo{ID: machineID, PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
				PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek)}}
			if out.Code, err = vaultops.MachineCodeWith(self, *own); err != nil {
				return "", err
			}
		}
		switch {
		case !out.InVault:
		case own != nil && out.VaultSigningFP == out.SigningFP:
			out.Signing = "ok"
		case own != nil && out.VaultSigningFP == "":
			out.Signing = "not-in-vault"
		case own != nil:
			out.Signing = "mismatch"
		}
		out.Warning = signingWarning(out.Signing, out.VaultSigningFP != "")
	}
	if out.Link, err = BuildMachineLink(machineID, out.Code); err != nil {
		return "", err
	}
	return jsonString(out)
}

// signingWarning explains an OwnMachine signing state ("" for "ok").
func signingWarning(state string, vaultHasKey bool) string {
	switch state {
	case "mismatch":
		return "The vault publishes another signing key for this device: someone replaced it in git. Do not let anyone vouch for this device until it is fixed."
	case "not-in-vault":
		return "The vault's record of this device has no signing key yet: it cannot be vouched for until this device publishes its key (open the vault's trust screen on this device)."
	case "none":
		if vaultHasKey {
			return "The vault publishes a signing key for this device, but this device holds none: someone else put it there. Do not let anyone vouch for this device."
		}
		return "This device has no signing key for this vault yet: confirm the vault ID on this device first."
	case "unreadable":
		return "This device's signing key copy does not open with its keys: do not let anyone vouch for this device; re-join or ask a member to remove and re-admit it."
	}
	return ""
}

// ownSigningKey is this device's own signing public key in repoID: its
// local wrapped-seed copy (made at Join / TrustVault), opened with ck and
// pq, never the machine file's block. state is "none" when there is no
// local copy and "unreadable" when it does not open (key nil); "" else.
func (c *Client) ownSigningKey(repoID, machineID string, ck ClassicalKey, pq hybrid.PQKey) (*sign.PublicKey, string) {
	w, err := c.readLocalSeed(repoID, machineID)
	if err == nil && w == nil {
		return nil, "none"
	}
	if err != nil || w.Scheme != members.SeedScheme {
		return nil, "unreadable"
	}
	dec := func(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }
	sealed := &hybrid.Sealed{
		ClassicalAlg: w.Classical.Alg, ClassicalCT: dec(w.Classical.CT),
		PQAlg: w.PQ.Alg, PQCT: dec(w.PQ.CT),
		Nonce: dec(w.Nonce), Ciphertext: dec(w.Wrapped),
	}
	seed, err := hybrid.UnwrapSigningSeed(sealed, machineID, ck, pq)
	if err != nil {
		return nil, "unreadable"
	}
	defer clear(seed)
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, "unreadable"
	}
	defer k.Wipe()
	pub := k.Public()
	return &pub, ""
}
