package members

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/iluxav/nvolt/pkg/core/machineid"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

// Membership records live in members/ next to machines/ (never read by
// ListMachines; upstream lists only machines/, secrets/ and wrapped_keys/).
const (
	Dir         = "members"
	GenesisFile = "genesis.json"
	Format      = "pqvolt-signed/1"
	// GenesisPath is the logical path of the genesis record.
	GenesisPath = Dir + "/" + GenesisFile
)

// Record types.
const (
	TypeGenesis = "genesis"
	TypeVouch   = "vouch"
	TypeRemoval = "removal"
	TypeReadmit = "readmit"
)

// Vault layouts in the genesis record.
const (
	LayoutOrg     = "org"
	LayoutProject = "project"
)

// RecordV is the version of every membership record.
const RecordV = 1

// Member is one machine key in a membership record. Signing nil is a
// pending member (opt-in of an existing vault): pinned by its encryption
// key fingerprints, it cannot sign until a member vouches its signing key.
type Member struct {
	MachineID   string               `json:"machine_id"`
	Signing     *types.SigningPublic `json:"signing"`
	PublicKeyFP string               `json:"public_key_fp"`
	PQFP        string               `json:"pq_fp"`
}

// Genesis is members/genesis.json, signed by the vault's throwaway root key
// ("root_sig"). The vault ID is sign.VaultID(Root).
type Genesis struct {
	Type      string              `json:"type"`
	V         int                 `json:"v"`
	Format    string              `json:"format"`
	Layout    string              `json:"layout"`
	Root      types.SigningPublic `json:"root"`
	Members   []Member            `json:"members"`
	CreatedAt time.Time           `json:"created_at"`
}

// Vouch makes a machine key a member.
type Vouch struct {
	Type      string    `json:"type"`
	V         int       `json:"v"`
	Member    Member    `json:"member"`
	CreatedAt time.Time `json:"created_at"`
}

// Kept is one file signed by a removed machine that stays valid.
type Kept struct {
	Path string `json:"path"`
	Hash string `json:"hash"` // signedfile.FileHash
}

// Removal removes a machine key. Access lists the environment labels the
// machine had a wrap for; Keep the files it signed that stay valid.
type Removal struct {
	Type      string    `json:"type"`
	V         int       `json:"v"`
	Member    Member    `json:"member"`
	Access    []string  `json:"access"`
	Keep      []Kept    `json:"keep"`
	CreatedAt time.Time `json:"created_at"`
}

// Readmit re-admits a removed machine ID with Member's keys. Removal is the
// record hash (signedfile.Hash) of the removal it answers.
type Readmit struct {
	Type      string    `json:"type"`
	V         int       `json:"v"`
	Member    Member    `json:"member"`
	Removal   string    `json:"removal"`
	CreatedAt time.Time `json:"created_at"`
}

var hashRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

func (m Member) check(needSigning bool) error {
	if m.MachineID == "" || machineid.Validate(m.MachineID) != nil || strings.HasPrefix(m.MachineID, "!") {
		return fmt.Errorf("members: invalid machine id %q", m.MachineID)
	}
	if m.PublicKeyFP == "" || m.PQFP == "" {
		return fmt.Errorf("members: member %s without key fingerprints", m.MachineID)
	}
	if m.Signing == nil {
		if needSigning {
			return fmt.Errorf("members: member %s without a signing key", m.MachineID)
		}
		return nil
	}
	_, err := PublicFrom(*m.Signing)
	return err
}

// SigningFP is the fingerprint of the member's signing key ("" when pending).
func (m Member) SigningFP() string {
	if m.Signing == nil {
		return ""
	}
	p, err := PublicFrom(*m.Signing)
	if err != nil {
		return ""
	}
	return p.Fingerprint()
}

// SameKey reports whether two member entries name the same machine key: the
// same ID and signing key, or (either side pending) the same ID and
// encryption fingerprints.
func (m Member) SameKey(o Member) bool {
	if m.MachineID != o.MachineID {
		return false
	}
	if m.Signing != nil && o.Signing != nil {
		return *m.Signing == *o.Signing
	}
	return m.PublicKeyFP == o.PublicKeyFP && m.PQFP == o.PQFP
}

// BuildGenesis signs g ("root_sig", path members/genesis.json) with the
// root key and returns the file and the vault ID. Type, V, Format and Root
// are set here; CreatedAt defaults to now.
func BuildGenesis(g Genesis, root *sign.PrivateKey) (data []byte, vaultID string, err error) {
	g.Type, g.V, g.Format = TypeGenesis, RecordV, Format
	g.Root = PublicOf(root.Public())
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now()
	}
	if err := g.check(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, "", err
	}
	vaultID = sign.VaultID(root.Public())
	data, err = signedfile.Sign(raw, signedfile.RoleRoot, vaultID, GenesisPath, "", root)
	if err != nil {
		return nil, "", err
	}
	return data, vaultID, nil
}

func (g *Genesis) check() error {
	if g.Type != TypeGenesis || g.V != RecordV || g.Format != Format {
		return errors.New("members: genesis: unsupported type, version or format")
	}
	if g.Layout != LayoutOrg && g.Layout != LayoutProject {
		return fmt.Errorf("members: genesis: invalid layout %q", g.Layout)
	}
	if _, err := PublicFrom(g.Root); err != nil {
		return err
	}
	if len(g.Members) == 0 {
		return errors.New("members: genesis without members")
	}
	seen := map[string]bool{}
	for _, m := range g.Members {
		if err := m.check(false); err != nil {
			return err
		}
		if seen[m.MachineID] {
			return fmt.Errorf("members: genesis lists %s twice", m.MachineID)
		}
		seen[m.MachineID] = true
	}
	return nil
}

func setHeader(rec any) (typ string, m *Member, err error) {
	switch r := rec.(type) {
	case *Vouch:
		r.Type, r.V = TypeVouch, RecordV
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now()
		}
		return TypeVouch, &r.Member, r.Member.check(true)
	case *Removal:
		r.Type, r.V = TypeRemoval, RecordV
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now()
		}
		if r.Access == nil {
			r.Access = []string{}
		}
		if r.Keep == nil {
			r.Keep = []Kept{}
		}
		return TypeRemoval, &r.Member, r.check()
	case *Readmit:
		r.Type, r.V = TypeReadmit, RecordV
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now()
		}
		if !hashRE.MatchString(r.Removal) {
			return "", nil, errors.New("members: readmit: invalid removal hash")
		}
		return TypeReadmit, &r.Member, r.Member.check(true)
	}
	return "", nil, fmt.Errorf("members: unsupported record %T", rec)
}

func (r *Removal) check() error {
	if err := r.Member.check(false); err != nil {
		return err
	}
	for _, k := range r.Keep {
		if signedfile.CheckPath(k.Path) != nil || !hashRE.MatchString(k.Hash) {
			return fmt.Errorf("members: removal: invalid keep entry %q", k.Path)
		}
	}
	return nil
}

// RecordName is "<type>-<machine_id>-<h16>.json" for a record's content.
func RecordName(typ, machineID string, data []byte) (string, error) {
	h, err := signedfile.Hash(data)
	if err != nil {
		return "", err
	}
	return typ + "-" + machineID + "-" + H16(h) + ".json", nil
}

// RecordPath is the logical path of a record file name.
func RecordPath(name string) string { return Dir + "/" + name }

// BuildRecord marshals a *Vouch, *Removal or *Readmit (type, version and a
// zero CreatedAt are filled in), names it after its hash and signs it
// (role record) as machine by.
func BuildRecord(rec any, vaultID string, by string, k *sign.PrivateKey) (name string, data []byte, err error) {
	typ, m, err := setHeader(rec)
	if err != nil {
		return "", nil, err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", nil, err
	}
	if name, err = RecordName(typ, m.MachineID, raw); err != nil {
		return "", nil, err
	}
	data, err = signedfile.Sign(raw, signedfile.RoleRecord, vaultID, RecordPath(name), by, k)
	if err != nil {
		return "", nil, err
	}
	return name, data, nil
}

// AddSignature adds machine by's signature to a record (the record hash and
// name do not change).
func AddSignature(data []byte, name, vaultID, by string, k *sign.PrivateKey) ([]byte, error) {
	return signedfile.Sign(data, signedfile.RoleRecord, vaultID, RecordPath(name), by, k)
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// ParseRecord parses a record file named name (genesis.json gives a
// *Genesis; other names a *Vouch, *Removal or *Readmit). It is strict:
// unknown fields and types are refused, v must be 1 and the name must match
// the record's type, machine ID and hash. Signatures are not checked here.
func ParseRecord(name string, data []byte) (any, error) {
	content, err := signedfile.Content(data)
	if err != nil {
		return nil, fmt.Errorf("members: %s: %w", name, err)
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(content, &head); err != nil {
		return nil, fmt.Errorf("members: %s: not a record", name)
	}
	if name == GenesisFile {
		var g Genesis
		if head.Type != TypeGenesis {
			return nil, fmt.Errorf("members: %s: not a genesis record", name)
		}
		if err := decodeStrict(content, &g); err != nil {
			return nil, fmt.Errorf("members: %s: %v", name, err)
		}
		if err := g.check(); err != nil {
			return nil, err
		}
		return &g, nil
	}
	var rec any
	var m *Member
	switch head.Type {
	case TypeVouch:
		r := &Vouch{}
		rec, m = r, &r.Member
	case TypeRemoval:
		r := &Removal{}
		rec, m = r, &r.Member
	case TypeReadmit:
		r := &Readmit{}
		rec, m = r, &r.Member
	default:
		return nil, fmt.Errorf("members: %s: unknown record type %q", name, head.Type)
	}
	if err := decodeStrict(content, rec); err != nil {
		return nil, fmt.Errorf("members: %s: %v", name, err)
	}
	var v int
	switch r := rec.(type) {
	case *Vouch:
		v, err = r.V, r.Member.check(true)
	case *Removal:
		v, err = r.V, r.check()
	case *Readmit:
		v, err = r.V, r.Member.check(true)
		if err == nil && !hashRE.MatchString(r.Removal) {
			err = errors.New("members: readmit: invalid removal hash")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("members: %s: %v", name, err)
	}
	if v != RecordV {
		return nil, fmt.Errorf("members: %s: unsupported version %d", name, v)
	}
	want, err := RecordName(head.Type, m.MachineID, data)
	if err != nil {
		return nil, err
	}
	if name != want {
		return nil, Unverified("signed vault: %s: record name does not match its content", RecordPath(name))
	}
	return rec, nil
}

// recordMember returns the member entry of a parsed record.
func recordMember(rec any) Member {
	switch r := rec.(type) {
	case *Vouch:
		return r.Member
	case *Removal:
		return r.Member
	case *Readmit:
		return r.Member
	}
	return Member{}
}
