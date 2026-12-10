package members

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// Status is a machine ID's membership status.
type Status string

const (
	StatusMember  Status = "member"
	StatusPending Status = "pending"
	StatusRemoved Status = "removed"
	StatusUnknown Status = "unknown"
)

// KeyEntry is a machine ID's key as resolved: Via is "genesis" or the hash
// of the vouch or re-admission record that installed it; Removed lists the
// removal hashes (not re-admitted) that remove this key.
type KeyEntry struct {
	Member  Member
	Via     string
	Removed []string
}

// Problem is a record that was not used, with the reason.
type Problem struct {
	Path, Reason string
}

// RememberedRemoval is a removal this machine has seen (trust store): it
// counts even after its record file is gone.
type RememberedRemoval struct {
	MachineID, SigningFP string
}

// ViaGenesis is KeyEntry.Via for genesis members.
const ViaGenesis = "genesis"

// State is the resolved membership of a signed vault.
type State struct {
	VaultID string
	Layout  string
	Genesis *Genesis
	// Machines holds every machine ID with a key: the current key of a
	// member or pending member, or the removed key of a removed machine.
	// IDs with two current keys are absent (StatusOf: unknown).
	Machines map[string]*KeyEntry
	// Removals and Readmits are the accepted records with a file, by hash.
	Removals map[string]*Removal
	Readmits map[string]*Readmit
	// Accepted maps the logical path of every accepted record to its hash.
	Accepted map[string]string
	// Ignored lists the records (and machine IDs) that were not used.
	Ignored []Problem

	ids        map[string]*idState
	removals   map[string]*removalInfo // accepted + remembered, by hash
	recIgnored map[*record]string
}

type idState struct {
	current  []candidate
	removed  []candidate
	conflict bool
}

type candidate struct {
	m        Member
	via      string
	removals []string // outstanding removals matching this key
}

type removalInfo struct {
	hash      string
	machineID string
	signingFP string
	member    *Member // nil for a remembered removal without file
	keep      map[[2]string]bool
	cleared   bool
}

func (r *removalInfo) matches(m Member) bool {
	if r.machineID != m.MachineID {
		return false
	}
	if r.member != nil {
		return r.member.SameKey(m)
	}
	return r.signingFP == m.SigningFP()
}

type record struct {
	name, path  string
	data        []byte
	typ         string
	rec         any
	member      Member
	sigs        []signedfile.Sig
	hash, fhash string
}

// Resolve reads <root>/members/ and resolves the vault's membership (see
// ResolveFiles).
func Resolve(root string, pinned string, remembered map[string]RememberedRemoval) (*State, error) {
	dir := filepath.Join(root, Dir)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("signed vault: failed to read %s: %w", dir, err)
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("signed vault: failed to read %s: %w", RecordPath(e.Name()), err)
		}
		files[e.Name()] = b
	}
	return ResolveFiles(files, pinned, remembered)
}

// VaultIDMismatch is the ErrVaultIDMismatch error.
func VaultIDMismatch(pinned, found string) error {
	return Errorf([]error{ErrVaultIDMismatch}, "signed vault: vault ID mismatch: this machine trusts %s, the vault is %s",
		sign.ShortVaultID(pinned), sign.ShortVaultID(found))
}

// ResolveFiles resolves membership from the files of members/ (file name →
// content). Rules, in order:
//
//  1. Exactly one genesis.json whose root_sig verifies under
//     sign.VaultID(root); that ID must equal pinned unless pinned is "".
//  2. Invalid records go to Ignored and never fail the vault.
//  3. Records are taken in record-hash order, repeatedly until nothing
//     changes: a record is accepted when one of its signatures is by a key
//     that may sign it in the current state (a member, or a removed key
//     whose removal keeps this record) and verifies. Vouches install keys
//     (not for a machine with an outstanding removal), removals remove
//     the matching key, a readmit referencing an accepted removal of the
//     same machine ID clears it and installs its key.
//  4. Accepted records whose signer no longer qualifies in the final state
//     are dropped and the resolution restarts without them.
//  5. Remembered removals count as accepted removals.
//  6. Two current keys for one machine ID: the ID is unknown (fail closed).
//  7. A removal signed by a removed machine counts only if kept by that
//     machine's removal (or if it removes the signer itself): of two
//     members removing each other, the lower record hash wins.
func ResolveFiles(files map[string][]byte, pinned string, remembered map[string]RememberedRemoval) (*State, error) {
	gdata, ok := files[GenesisFile]
	if !ok {
		return nil, Unverified("signed vault: %s missing", GenesisPath)
	}
	grec, err := ParseRecord(GenesisFile, gdata)
	if err != nil {
		return nil, Unverified("signed vault: %s: %v", GenesisPath, err)
	}
	g := grec.(*Genesis)
	rootPub, err := PublicFrom(g.Root)
	if err != nil {
		return nil, Unverified("signed vault: %s: %v", GenesisPath, err)
	}
	vaultID := sign.VaultID(rootPub)
	if _, err := signedfile.Verify(gdata, signedfile.RoleRoot, vaultID, GenesisPath, rootPub); err != nil {
		return nil, SigError(GenesisPath, err)
	}
	if pinned != "" && pinned != vaultID {
		return nil, VaultIDMismatch(pinned, vaultID)
	}

	var ignored []Problem
	var recs []*record
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == GenesisFile {
			continue
		}
		path := RecordPath(name)
		data := files[name]
		if !strings.HasSuffix(name, ".json") || signedfile.CheckPath(path) != nil {
			ignored = append(ignored, Problem{path, "not a membership record"})
			continue
		}
		rec, err := ParseRecord(name, data)
		if err != nil {
			ignored = append(ignored, Problem{path, reasonOf(path, err)})
			continue
		}
		sigs, err := signedfile.RecordSigs(data)
		if err != nil {
			reason := "not signed"
			if !strings.Contains(err.Error(), "not signed") {
				reason = err.Error()
			}
			ignored = append(ignored, Problem{path, reason})
			continue
		}
		h, _ := signedfile.Hash(data)
		fh, _ := signedfile.FileHash(data)
		recs = append(recs, &record{name: name, path: path, data: data, typ: typeOf(rec), rec: rec,
			member: recordMember(rec), sigs: sigs, hash: h, fhash: fh})
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].hash != recs[j].hash {
			return recs[i].hash < recs[j].hash
		}
		return recs[i].name < recs[j].name
	})

	r := &resolver{g: g, vaultID: vaultID, remembered: remembered, verified: map[verifyKey]error{}}
	excluded := map[*record]bool{}
	for {
		var accepted []*record
		isAccepted := map[*record]bool{}
		st := r.compute(accepted)
		for changed := true; changed; {
			changed = false
			for _, rc := range recs {
				if isAccepted[rc] || excluded[rc] {
					continue
				}
				if _, why := r.validSigner(st, rc); why != "" {
					continue
				}
				if rc.typ == TypeReadmit && !r.readmitTargetKnown(st, rc) {
					continue
				}
				accepted = append(accepted, rc)
				isAccepted[rc] = true
				st = r.compute(accepted)
				changed = true
			}
		}
		dropped := false
		for _, rc := range accepted {
			if _, why := r.validSigner(st, rc); why != "" {
				excluded[rc] = true
				dropped = true
			}
		}
		if dropped {
			continue
		}
		// Final state: report everything not used.
		for _, rc := range recs {
			if why, bad := st.recIgnored[rc]; bad {
				ignored = append(ignored, Problem{rc.path, why})
				continue
			}
			if isAccepted[rc] {
				st.Accepted[rc.path] = rc.hash
				continue
			}
			_, why := r.validSigner(st, rc)
			if why == "" && rc.typ == TypeReadmit {
				why = "readmit references unknown removal " + H12(rc.rec.(*Readmit).Removal)
			}
			ignored = append(ignored, Problem{rc.path, why})
		}
		ids := make([]string, 0, len(st.ids))
		for id := range st.ids {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if st.ids[id].conflict {
				ignored = append(ignored, Problem{"", "two signing keys vouched for machine " + id})
			}
		}
		sort.SliceStable(ignored, func(i, j int) bool { return ignored[i].Path < ignored[j].Path })
		st.Ignored = ignored
		return st, nil
	}
}

func typeOf(rec any) string {
	switch rec.(type) {
	case *Vouch:
		return TypeVouch
	case *Removal:
		return TypeRemoval
	case *Readmit:
		return TypeReadmit
	}
	return ""
}

// reasonOf strips the "signed vault: <path>: " prefix of an error text.
func reasonOf(path string, err error) string {
	return strings.TrimPrefix(err.Error(), "signed vault: "+path+": ")
}

type verifyKey struct {
	rec    *record
	signer string
	fp     string
}

type resolver struct {
	g          *Genesis
	vaultID    string
	remembered map[string]RememberedRemoval
	verified   map[verifyKey]error
}

func (r *resolver) verify(rc *record, s signedfile.Sig, pub sign.PublicKey) error {
	k := verifyKey{rc, s.Signer, pub.Fingerprint()}
	if err, ok := r.verified[k]; ok {
		return err
	}
	err := signedfile.VerifyRecordSig(rc.data, s, r.vaultID, rc.path, pub)
	r.verified[k] = err
	return err
}

// readmitTargetKnown: the readmit's removal is an accepted (or remembered)
// removal of the same machine ID.
func (r *resolver) readmitTargetKnown(st *State, rc *record) bool {
	ra := rc.rec.(*Readmit)
	ri, ok := st.removals[ra.Removal]
	return ok && ri.machineID == ra.Member.MachineID
}

// validSigner returns the first signer of rc that may sign it in st and whose
// signature verifies, or the reason none does.
func (r *resolver) validSigner(st *State, rc *record) (string, string) {
	var reasons []string
	for _, s := range rc.sigs {
		_, err := st.CheckSigner(s.Signer, rc.path, rc.fhash, func(p sign.PublicKey) error { return r.verify(rc, s, p) })
		if err == nil {
			return s.Signer, ""
		}
		// Rule 7: a removal signed by the machine it removes (resigning).
		if rc.typ == TypeRemoval && s.Signer == rc.member.MachineID {
			for _, c := range st.keysOf(s.Signer) {
				if c.m.Signing == nil || !c.m.SameKey(rc.member) {
					continue
				}
				if p, perr := PublicFrom(*c.m.Signing); perr == nil && r.verify(rc, s, p) == nil {
					return s.Signer, ""
				}
			}
		}
		why := reasonOf(rc.path, err)
		if rc.typ == TypeRemoval && st.StatusOf(s.Signer) == StatusRemoved && strings.Contains(why, "was removed") {
			why = "removal by removed machine " + s.Signer + " ignored"
		}
		reasons = append(reasons, why)
	}
	if len(reasons) == 0 {
		return "", "not signed"
	}
	return "", strings.Join(reasons, "; ")
}

// compute builds the state from the genesis, the accepted records and the
// remembered removals. It does not depend on the order of accepted.
func (r *resolver) compute(accepted []*record) *State {
	st := &State{
		VaultID: r.vaultID, Layout: r.g.Layout, Genesis: r.g,
		Machines: map[string]*KeyEntry{}, Removals: map[string]*Removal{}, Readmits: map[string]*Readmit{},
		Accepted: map[string]string{}, ids: map[string]*idState{}, removals: map[string]*removalInfo{},
		recIgnored: map[*record]string{},
	}
	for h, rr := range r.remembered {
		st.removals[h] = &removalInfo{hash: h, machineID: rr.MachineID, signingFP: rr.SigningFP}
	}
	for _, rc := range accepted {
		if rm, ok := rc.rec.(*Removal); ok {
			m := rm.Member
			keep := map[[2]string]bool{}
			for _, k := range rm.Keep {
				keep[[2]string{k.Path, k.Hash}] = true
			}
			st.removals[rc.hash] = &removalInfo{hash: rc.hash, machineID: m.MachineID, signingFP: m.SigningFP(), member: &m, keep: keep}
			st.Removals[rc.hash] = rm
		}
	}
	// Readmits clear the removals they reference (same machine ID).
	type cand struct {
		m   Member
		via string
		rc  *record
	}
	cands := map[string][]cand{}
	for _, m := range r.g.Members {
		cands[m.MachineID] = append(cands[m.MachineID], cand{m, ViaGenesis, nil})
	}
	for _, rc := range accepted {
		switch x := rc.rec.(type) {
		case *Readmit:
			ri, ok := st.removals[x.Removal]
			if !ok || ri.machineID != x.Member.MachineID {
				continue
			}
			ri.cleared = true
			st.Readmits[rc.hash] = x
			cands[x.Member.MachineID] = append(cands[x.Member.MachineID], cand{x.Member, rc.hash, rc})
		case *Vouch:
			cands[x.Member.MachineID] = append(cands[x.Member.MachineID], cand{x.Member, rc.hash, rc})
		}
	}
	// Removed machines without any key candidate still have a status.
	for _, ri := range st.removals {
		if _, ok := cands[ri.machineID]; !ok {
			cands[ri.machineID] = nil
		}
	}
	for id, cs := range cands {
		sort.SliceStable(cs, func(i, j int) bool { return cs[i].via < cs[j].via })
		var outstanding, all []*removalInfo
		for _, ri := range st.removals {
			if ri.machineID == id {
				all = append(all, ri)
				if !ri.cleared {
					outstanding = append(outstanding, ri)
				}
			}
		}
		is := &idState{}
		for _, c := range cs {
			var matchOut []string
			matchAll := false
			for _, ri := range all {
				if ri.matches(c.m) {
					matchAll = true
					if !ri.cleared {
						matchOut = append(matchOut, ri.hash)
					}
				}
			}
			sort.Strings(matchOut)
			isReadmit := c.rc != nil && c.rc.typ == TypeReadmit
			switch {
			case len(matchOut) > 0:
				is.removed = mergeCand(is.removed, candidate{c.m, c.via, matchOut})
			case matchAll && !isReadmit:
				// A removed key comes back only through a readmit naming it.
				if c.rc != nil {
					st.recIgnored[c.rc] = "vouch for removed machine " + id + ": re-admission needed"
				}
			case !isReadmit && c.rc != nil && len(outstanding) > 0:
				st.recIgnored[c.rc] = "vouch for removed machine " + id + ": re-admission needed"
			default:
				is.current = mergeCand(is.current, candidate{c.m, c.via, nil})
			}
		}
		if len(is.current) > 1 {
			is.conflict = true
		}
		st.ids[id] = is
		switch {
		case is.conflict:
		case len(is.current) == 1:
			c := is.current[0]
			st.Machines[id] = &KeyEntry{Member: c.m, Via: c.via}
		case len(is.removed) > 0:
			c := is.removed[0]
			st.Machines[id] = &KeyEntry{Member: c.m, Via: c.via, Removed: c.removals}
		}
	}
	return st
}

// mergeCand adds c unless a candidate with the same key is there; a pending
// entry (no signing key) is upgraded by a signed one with the same
// fingerprints.
func mergeCand(list []candidate, c candidate) []candidate {
	for i, x := range list {
		if x.m.SameKey(c.m) {
			if x.m.Signing == nil && c.m.Signing != nil {
				list[i].m, list[i].via = c.m, c.via
			}
			list[i].removals = mergeStrings(list[i].removals, c.removals)
			return list
		}
	}
	return append(list, c)
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// StatusOf returns a machine ID's status.
func (s *State) StatusOf(id string) Status {
	is, ok := s.ids[id]
	if !ok || is.conflict {
		return StatusUnknown
	}
	if len(is.current) == 1 {
		if is.current[0].m.Signing == nil {
			return StatusPending
		}
		return StatusMember
	}
	if len(is.removed) > 0 {
		return StatusRemoved
	}
	return StatusUnknown
}

// AllKeys returns every signing key id has had in this state: the current
// key and removed keys (none for an ID with two current keys). It is for
// checking content taken from history (vault verify --fix), not for deciding
// who may sign now (CheckSigner).
func (s *State) AllKeys(id string) []sign.PublicKey {
	var out []sign.PublicKey
	for _, c := range s.keysOf(id) {
		if c.m.Signing == nil {
			continue
		}
		if p, err := PublicFrom(*c.m.Signing); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// HasConflict reports whether id has two current keys (StatusOf: unknown).
func (s *State) HasConflict(id string) bool {
	is, ok := s.ids[id]
	return ok && is.conflict
}

// KeyOf returns the current signing key of a member.
func (s *State) KeyOf(id string) (sign.PublicKey, bool) {
	if s.StatusOf(id) != StatusMember {
		return sign.PublicKey{}, false
	}
	p, err := PublicFrom(*s.ids[id].current[0].m.Signing)
	return p, err == nil
}

// Outstanding returns the hashes of the removals of id that are not
// re-admitted (sorted), whether or not they match the current key.
func (s *State) Outstanding(id string) []string {
	var out []string
	for h, ri := range s.removals {
		if ri.machineID == id && !ri.cleared {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// RemovalOf returns a removal by hash: the record (nil for a remembered
// removal whose file is gone) and whether it is known.
func (s *State) RemovalOf(hash string) (*Removal, bool) {
	_, ok := s.removals[hash]
	return s.Removals[hash], ok
}

// RemovalSigningFP returns the signing fingerprint a known removal names.
func (s *State) RemovalSigningFP(hash string) (string, bool) {
	ri, ok := s.removals[hash]
	if !ok {
		return "", false
	}
	return ri.signingFP, true
}

func (s *State) keysOf(id string) []candidate {
	is, ok := s.ids[id]
	if !ok {
		return nil
	}
	var out []candidate
	if !is.conflict {
		out = append(out, is.current...)
	}
	return append(out, is.removed...)
}

// SignerOK reports whether id's key may sign a file with this path and file
// hash: id is a member, or it was removed and {path, fileHash} is in that
// removal's keep list. It does not check a signature (see CheckSigner).
func (s *State) SignerOK(id string, fileHash, path string) error {
	switch s.StatusOf(id) {
	case StatusMember:
		return nil
	case StatusPending:
		return pendingErr(id)
	case StatusRemoved:
		for _, c := range s.ids[id].removed {
			if s.kept(c, path, fileHash) {
				return nil
			}
		}
		return s.removedErr(path, id, s.ids[id].removed[0].removals)
	}
	return Unverified("signed vault: %s: signer %s is not a member", path, id)
}

func pendingErr(id string) error {
	return Unverified("signed vault: machine %s is pending: a member must vouch for its signing key first (pqvolt machine vouch %s)", id, id)
}

func (s *State) removedErr(path, id string, removals []string) error {
	h := ""
	if len(removals) > 0 {
		h = H12(removals[0])
	}
	return Unverified("signed vault: %s: signer %s was removed (removal %s) and this file is not listed in that removal", path, id, h)
}

func (s *State) kept(c candidate, path, fileHash string) bool {
	for _, h := range c.removals {
		if ri := s.removals[h]; ri != nil && ri.keep[[2]string{path, fileHash}] {
			return true
		}
	}
	return false
}

// CheckSigner checks a signature by machine id on the file at path (file
// hash fileHash): verify is called with each key id has (current, then
// removed keys) until one verifies and may sign this file. It returns that
// key, or the exact signed-vault error.
func (s *State) CheckSigner(id, path, fileHash string, verify func(sign.PublicKey) error) (sign.PublicKey, error) {
	is, ok := s.ids[id]
	if !ok || is.conflict {
		return sign.PublicKey{}, Unverified("signed vault: %s: signer %s is not a member", path, id)
	}
	var firstErr error
	if len(is.current) == 1 {
		c := is.current[0]
		if c.m.Signing == nil {
			return sign.PublicKey{}, pendingErr(id)
		}
		p, err := PublicFrom(*c.m.Signing)
		if err == nil {
			if err = verify(p); err == nil {
				return p, nil
			}
		}
		firstErr = SigError(path, err)
	}
	for _, c := range is.removed {
		if c.m.Signing == nil {
			continue
		}
		p, err := PublicFrom(*c.m.Signing)
		if err != nil {
			continue
		}
		if err := verify(p); err != nil {
			if firstErr == nil {
				firstErr = SigError(path, err)
			}
			continue
		}
		if s.kept(c, path, fileHash) {
			return p, nil
		}
		return sign.PublicKey{}, s.removedErr(path, id, c.removals)
	}
	if firstErr == nil {
		firstErr = Unverified("signed vault: %s: signer %s is not a member", path, id)
	}
	return sign.PublicKey{}, firstErr
}

// Members returns every machine ID with its status (sorted by ID).
func (s *State) Members() []Member {
	ids := make([]string, 0, len(s.Machines))
	for id := range s.Machines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Member, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.Machines[id].Member)
	}
	return out
}
