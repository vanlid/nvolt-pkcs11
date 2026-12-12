// Package trust is a machine's local memory of a signed vault (release
// 1.0.25.3): the pinned vault ID, the keys accepted for every machine ID, the
// removals seen and every environment's key chain. It is never stored in the
// repo; the caller passes the file path (CLI: ~/.nvolt/trust/, apps: their
// data directory). Pure Go.
package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/atomicfile"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// StoreV is the trust file version.
const StoreV = 1

// Known is what a machine ID's keys were last accepted as.
type Known struct {
	SigningFP   string `json:"signing_fp"`
	PublicKeyFP string `json:"public_key_fp"`
	PQFP        string `json:"pq_fp"`
}

// Store is one vault's trust file.
type Store struct {
	V        int                                  `json:"v"`
	Location string                               `json:"location"`
	VaultID  string                               `json:"vault_id"`
	Machines map[string]Known                     `json:"machines"`
	Removals map[string]members.RememberedRemoval `json:"removals"`
	Envs     map[string][]string                  `json:"envs"`
}

// New returns an empty store for a location.
func New(location string) *Store {
	s := &Store{V: StoreV, Location: location}
	s.init()
	return s
}

func (s *Store) init() {
	if s.V == 0 {
		s.V = StoreV
	}
	if s.Machines == nil {
		s.Machines = map[string]Known{}
	}
	if s.Removals == nil {
		s.Removals = map[string]members.RememberedRemoval{}
	}
	if s.Envs == nil {
		s.Envs = map[string][]string{}
	}
}

// LocationKey names a vault's location: "remote:<host>/<path>" from the git
// remote URL (lowercase host; scheme, user, ".git", trailing "/" and the
// scheme's default port dropped, so https://, ssh://git@ and git@host: /
// host: forms are equal; on github.com the owner and repo are lowercased,
// as GitHub treats them case-insensitively), plus "#<sub>" for a project
// vault (sub ".nvolt", or "<dir>/.nvolt" for a project vault below the
// repository root); "path:<absPath>" (plus "#<sub>") when there is no
// remote. Review 25.4 A6/B-M4: before, case, port and the user-less scp
// form gave other keys (LegacyLocationKeys).
func LocationKey(remoteURL, sub, absPath string) string {
	suffix := ""
	if sub != "" {
		suffix = "#" + sub
	}
	u := strings.TrimSpace(remoteURL)
	if u == "" {
		return "path:" + absPath + suffix
	}
	scheme := ""
	if i := strings.Index(u, "://"); i >= 0 {
		scheme = strings.ToLower(u[:i])
		u = u[i+3:]
		if j := strings.IndexByte(u, '/'); j >= 0 {
			if at := strings.LastIndexByte(u[:j], '@'); at >= 0 {
				u = u[at+1:]
			}
		}
	} else if scpLike(u) {
		// scp-like: [user@]host:owner/repo
		if at := strings.IndexByte(u, '@'); at >= 0 && at < strings.IndexByte(u, ':') {
			u = u[at+1:]
		}
		u = strings.Replace(u, ":", "/", 1)
		scheme = "ssh"
	}
	for strings.HasSuffix(u, "/") {
		u = strings.TrimSuffix(u, "/")
	}
	u = strings.TrimSuffix(u, ".git")
	host, rest, _ := strings.Cut(u, "/")
	host = strings.ToLower(host)
	if h, port, ok := strings.Cut(host, ":"); ok && port == defaultPorts[scheme] {
		host = h
	}
	if host == "github.com" {
		rest = strings.ToLower(rest)
	}
	return "remote:" + host + "/" + rest + suffix
}

var defaultPorts = map[string]string{"ssh": "22", "https": "443", "http": "80", "git": "9418"}

// scpLike: "[user@]host:path" (no scheme): a ':' before the first '/', and
// a host part that is not a Windows drive letter.
func scpLike(u string) bool {
	c := strings.IndexByte(u, ':')
	if c <= 0 {
		return false
	}
	if s := strings.IndexByte(u, '/'); s >= 0 && s < c {
		return false
	}
	if strings.ContainsRune(u, '\\') {
		return false
	}
	host := u[:c]
	if at := strings.IndexByte(host, '@'); at >= 0 {
		return true
	}
	return len(host) > 1
}

// legacyLocationKey is LocationKey before review 25.4: only the host was
// lowercased, ports and the user-less scp form were kept.
func legacyLocationKey(remoteURL, sub, absPath string) string {
	suffix := ""
	if sub != "" {
		suffix = "#" + sub
	}
	u := strings.TrimSpace(remoteURL)
	if u == "" {
		return "path:" + absPath + suffix
	}
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if j := strings.IndexByte(u, '/'); j >= 0 {
			if at := strings.LastIndexByte(u[:j], '@'); at >= 0 {
				u = u[at+1:]
			}
		}
	} else if at := strings.IndexByte(u, '@'); at >= 0 && strings.Contains(u[at:], ":") {
		u = u[at+1:]
		u = strings.Replace(u, ":", "/", 1)
	}
	for strings.HasSuffix(u, "/") {
		u = strings.TrimSuffix(u, "/")
	}
	u = strings.TrimSuffix(u, ".git")
	host, rest, _ := strings.Cut(u, "/")
	return "remote:" + strings.ToLower(host) + "/" + rest + suffix
}

// LegacyLocationKeys lists the keys an earlier pqvolt may have pinned the
// same vault under, other than LocationKey(remoteURL, sub, absPath): the
// pre-25.4-review spelling of the remote (with sub ".nvolt" for every
// project vault: one store per repository), and, when there is a remote,
// the "path:" key of a vault pinned before the remote was added.
func LegacyLocationKeys(remoteURL, sub, absPath string) []string {
	cur := LocationKey(remoteURL, sub, absPath)
	var out []string
	add := func(k string) {
		if k == cur {
			return
		}
		for _, o := range out {
			if o == k {
				return
			}
		}
		out = append(out, k)
	}
	if strings.TrimSpace(remoteURL) == "" {
		return nil
	}
	legacySub := sub
	if sub != "" {
		legacySub = ".nvolt"
	}
	add(legacyLocationKey(remoteURL, legacySub, absPath))
	add("path:" + absPath + suffixOf(legacySub))
	return out
}

func suffixOf(sub string) string {
	if sub == "" {
		return ""
	}
	return "#" + sub
}

// LoadMigrating loads the store at p (location loc). When p does not exist,
// it looks at the legacy locations (pathOf gives their files): a legacy
// store pinned to vaultID (the vault ID of the genesis on disk) is moved to
// p (saved there, the legacy file removed) so a pin never silently stops
// applying; when the vault on disk has no genesis (vaultID ""), a pinned
// legacy store is returned unchanged, so the caller's downgrade check
// refuses an unsigned-looking vault there. Legacy stores of other vaults are
// left alone.
func LoadMigrating(p, loc string, legacy []string, pathOf func(string) string, vaultID string) (*Store, error) {
	if _, err := os.Stat(p); err == nil || !errors.Is(err, os.ErrNotExist) {
		return Load(p)
	}
	for _, l := range legacy {
		lp := pathOf(l)
		if _, err := os.Stat(lp); err != nil {
			continue
		}
		ls, err := Load(lp)
		if err != nil {
			return nil, err
		}
		if ls.Pinned() == "" {
			continue
		}
		if vaultID == "" {
			return ls, nil
		}
		if ls.Pinned() != vaultID {
			continue
		}
		ls.Location = loc
		if err := ls.Save(p); err != nil {
			return nil, err
		}
		if err := os.Remove(lp); err != nil {
			return nil, err
		}
		return ls, nil
	}
	return Load(p)
}

// FileName is the trust file name of a location: the first 32 hex digits of
// SHA-256(location) + ".json".
func FileName(location string) string {
	h := sha256.Sum256([]byte(location))
	return hex.EncodeToString(h[:])[:32] + ".json"
}

// Load reads a trust file; an absent file gives an empty store.
func Load(path string) (*Store, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return New(""), nil
	}
	if err != nil {
		return nil, fmt.Errorf("trust: %w", err)
	}
	var s Store
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("trust: %s: %w", path, err)
	}
	if s.V != StoreV {
		return nil, fmt.Errorf("trust: %s: unsupported version %d", path, s.V)
	}
	s.init()
	return &s, nil
}

// Save writes the store atomically (file 0600, directory 0700).
func (s *Store) Save(path string) error {
	s.init()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o600, 0o700)
}

// Pinned returns the pinned vault ID ("" if none).
func (s *Store) Pinned() string { return s.VaultID }

// Pin pins a vault ID; changing a pinned ID is refused (ErrVaultIDMismatch).
func (s *Store) Pin(vaultID string) error {
	if err := sign.CheckVaultID(vaultID); err != nil {
		return err
	}
	if s.VaultID != "" && s.VaultID != vaultID {
		return members.VaultIDMismatch(s.VaultID, vaultID)
	}
	s.VaultID = vaultID
	return nil
}

func keyChanged(id string) error {
	return members.Errorf([]error{members.ErrKeyChanged, members.ErrUnverified},
		"signed vault: machine %s changed its key without a change signed by its previous key", id)
}

// CheckKnown reports ErrKeyChanged when id is known with another signing
// key (fp). Unknown IDs and pending entries pass.
func (s *Store) CheckKnown(id, signingFP string) error {
	k, ok := s.Machines[id]
	if !ok || k.SigningFP == "" || k.SigningFP == signingFP {
		return nil
	}
	return keyChanged(id)
}

// CheckMachines updates the key memory from a resolved state and the
// verified machine files (ID → machine; may miss machines). Per current
// member or pending member: an unknown ID is learnt; the same signing key
// learns new encryption fingerprints (the machine file is self-signed by
// that key); another signing key is accepted only when the state's entry
// comes from a re-admission of a removal of the known key, else
// ErrKeyChanged. Every accepted removal is remembered.
func (s *Store) CheckMachines(st *members.State, files map[string]*types.MachineInfo) (changed bool, err error) {
	s.init()
	ids := make([]string, 0, len(st.Machines))
	for id := range st.Machines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var errs []error
	for _, id := range ids {
		status := st.StatusOf(id)
		if status != members.StatusMember && status != members.StatusPending {
			continue
		}
		e := st.Machines[id]
		want := Known{SigningFP: e.Member.SigningFP(), PublicKeyFP: e.Member.PublicKeyFP, PQFP: e.Member.PQFP}
		fromFile := false
		if m := files[id]; m != nil && m.PQ != nil && want.SigningFP != "" &&
			m.Signing != nil && m.Signing.Fingerprint == want.SigningFP {
			want.PublicKeyFP, want.PQFP = m.Fingerprint, m.PQ.Fingerprint
			fromFile = true
		}
		k, ok := s.Machines[id]
		switch {
		case !ok:
		case k.SigningFP == want.SigningFP:
			if !fromFile {
				continue // nothing new to learn without the machine file
			}
		case k.SigningFP == "" && k.PublicKeyFP == e.Member.PublicKeyFP && k.PQFP == e.Member.PQFP:
			// a pending member vouched with its pinned encryption keys
		case s.readmitted(st, e, k):
		default:
			errs = append(errs, keyChanged(id))
			continue
		}
		if k != want {
			s.Machines[id] = want
			changed = true
		}
	}
	for h, rm := range st.Removals {
		if _, ok := s.Removals[h]; !ok {
			s.Removals[h] = members.RememberedRemoval{MachineID: rm.Member.MachineID, SigningFP: rm.Member.SigningFP()}
			changed = true
		}
	}
	return changed, errors.Join(errs...)
}

// readmitted: e was installed by a readmit whose removal names the known key.
func (s *Store) readmitted(st *members.State, e *members.KeyEntry, k Known) bool {
	ra := st.Readmits[e.Via]
	if ra == nil {
		return false
	}
	fp, ok := st.RemovalSigningFP(ra.Removal)
	if !ok {
		return false
	}
	return fp == k.SigningFP
}

func envFork(format string, args ...any) error {
	return members.Errorf([]error{members.ErrEnvFork, members.ErrUnverified}, format, args...)
}

// CheckEnv checks an environment's key chain (public key fingerprints,
// oldest → current) against memory: nothing stored → learn; stored is a
// prefix of chain → learn (newer); chain is a prefix of stored → accept
// unchanged (older branch); otherwise ErrEnvFork.
func (s *Store) CheckEnv(label string, chain []string) (changed bool, err error) {
	s.init()
	if len(chain) == 0 {
		return false, fmt.Errorf("trust: empty key chain for %s", label)
	}
	stored := s.Envs[label]
	switch {
	case len(stored) == 0:
	case isPrefix(stored, chain):
		if len(stored) == len(chain) {
			return false, nil
		}
	case isPrefix(chain, stored):
		return false, nil
	default:
		return false, envFork("signed vault: environment %s changed its key without a handover from the previous key", label)
	}
	s.Envs[label] = append([]string(nil), chain...)
	return true, nil
}

// KnowsEnv reports whether the environment label is remembered.
func (s *Store) KnowsEnv(label string) bool { return len(s.Envs[label]) > 0 }

func isPrefix(p, x []string) bool {
	if len(p) > len(x) {
		return false
	}
	for i := range p {
		if p[i] != x[i] {
			return false
		}
	}
	return true
}
