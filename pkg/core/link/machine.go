package link

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/machineid"
)

// Machine QR (25.3, "machine QR for approving"): a verify-only payload that
// `pqvolt machine show --qr` and the apps' own-machine screen show, and that
// an app scans with "Approve by scan" on a machine waiting for access:
//
//	nvolt://machine?id=<machine ID>&fp=<machine code>[&vault=<vault ID>]
//
// It carries the machine ID and the machine code (hybrid.MachineCode: the
// combined fingerprint of the classical and the ML-KEM public key; in a
// signed vault the v2 code, hybrid.MachineCodeV2, which also covers the
// machine's signing key, review 25.4 A2: same form, the scanner compares it
// with the record's vaultops.ApprovalCode), never a
// key and nothing secret; git stays the transport (join writes
// machines/<id>.json, grant writes the wraps). The scanning app looks the ID
// up in its pulled copy of the vault and offers Grant only when the record's
// code equals the scanned one.
//
// vault is a signed vault's ID (sign.CheckVaultID), as in the repo link:
// parsed (strict, at most once) and returned; nothing emits or acts on it in
// the machine QR yet.

// MachinePrefix is the fixed start of every machine QR payload.
const MachinePrefix = "nvolt://machine?"

// maxMachineLen bounds a machine payload (an ID of at most 128 bytes, each
// percent-encoded, plus the code and a vault ID fits easily).
const maxMachineLen = 640

// maxMachineID bounds a machine ID in a payload, in bytes.
const maxMachineID = 128

// Machine is a parsed machine QR payload. Code is canonical
// ("XXXX-XXXX-XXXX-XXXX-XXXX"); VaultID is a signed vault's ID ("" when absent).
type Machine struct {
	ID      string `json:"id"`
	Code    string `json:"code"`
	VaultID string `json:"vault_id,omitempty"`
}

// CheckMachineID validates a machine ID for a payload: 1-128 bytes of valid
// UTF-8 without control characters, and the vault's machine-ID rule
// (machineid.Validate: no '/', '\' or ".."). Errors never echo the ID.
func CheckMachineID(id string) error {
	if id == "" || len(id) > maxMachineID || !utf8.ValidString(id) {
		return errors.New("invalid machine ID in machine QR")
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return errors.New("invalid machine ID in machine QR")
		}
	}
	if machineid.Validate(id) != nil {
		return errors.New("invalid machine ID in machine QR")
	}
	return nil
}

// EncodeMachine returns the payload for m: id first, then fp, then vault
// when set; every value URL-encoded. m.Code may be in any form
// hybrid.ParseMachineCode accepts; the payload carries the canonical one.
// ParseMachine(EncodeMachine(m)) returns m with the code canonical.
func EncodeMachine(m Machine) (string, error) {
	if err := CheckMachineID(m.ID); err != nil {
		return "", err
	}
	c, err := hybrid.ParseMachineCode(m.Code)
	if err != nil {
		return "", err
	}
	s := MachinePrefix + "id=" + url.QueryEscape(m.ID) + "&fp=" + c
	if m.VaultID != "" {
		if err := CheckVault(m.VaultID); err != nil {
			return "", err
		}
		s += "&vault=" + url.QueryEscape(m.VaultID)
	}
	return s, nil
}

// ParseMachine strictly parses a machine QR payload. Rules: surrounding
// whitespace is trimmed; at most 640 printable ASCII characters; it must
// start with exactly "nvolt://machine?"; the query holds exactly one id, one
// fp and at most one vault (CheckVault: a signed vault ID) and nothing else; id must
// pass CheckMachineID and fp must be a canonical machine code (a QR is made
// by EncodeMachine, so nothing else is accepted). A repo link
// ("nvolt://add?...") is refused with an error saying so.
func ParseMachine(uri string) (Machine, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return Machine{}, errors.New("empty machine QR")
	}
	if len(uri) > maxMachineLen {
		return Machine{}, errors.New("machine QR too long")
	}
	for i := 0; i < len(uri); i++ {
		if c := uri[i]; c <= ' ' || c >= 0x7f {
			return Machine{}, errors.New("machine QR contains whitespace, control or non-ASCII characters")
		}
	}
	if strings.HasPrefix(uri, Prefix) {
		return Machine{}, errors.New("this is a repo link (Add repo > Scan QR), not a machine QR")
	}
	if !strings.HasPrefix(uri, MachinePrefix) {
		return Machine{}, errors.New("not a pqvolt machine QR (want nvolt://machine?id=...)")
	}
	q := uri[len(MachinePrefix):]
	if strings.ContainsAny(q, "#;") {
		return Machine{}, errors.New("machine QR has a fragment or ';' separator")
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return Machine{}, errors.New("malformed machine QR")
	}
	for k, v := range vals {
		if k != "id" && k != "fp" && k != "vault" {
			return Machine{}, errors.New("machine QR has an unknown parameter")
		}
		if len(v) != 1 {
			return Machine{}, errors.New("machine QR repeats a parameter")
		}
	}
	idv, ok := vals["id"]
	if !ok {
		return Machine{}, errors.New("machine QR has no machine ID")
	}
	if err := CheckMachineID(idv[0]); err != nil {
		return Machine{}, err
	}
	fpv, ok := vals["fp"]
	if !ok {
		return Machine{}, errors.New("machine QR has no machine code")
	}
	if c, err := hybrid.ParseMachineCode(fpv[0]); err != nil || c != fpv[0] {
		return Machine{}, errors.New("machine QR has an invalid machine code")
	}
	m := Machine{ID: idv[0], Code: fpv[0]}
	if vv, ok := vals["vault"]; ok {
		if err := CheckVault(vv[0]); err != nil {
			return Machine{}, err
		}
		m.VaultID = vv[0]
	}
	return m, nil
}
