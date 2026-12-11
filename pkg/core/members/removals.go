package members

import (
	"errors"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// Which removal records count (review 25.4 A1/A5).
//
// Signatures carry no trustworthy time, so a removed key can always claim
// that what it signs now was signed before its removal. Ordering is by
// reference: a removal lists (keep) the files of the removed key that stay
// valid, so anything else the removed key signed, and anything that depends
// on it (a machine it vouched for, that machine's records, ...), comes
// after the removal. Rules:
//
//   - A removal Q "hits" a removal R when R's signer key is the key Q
//     removes and R is not in Q's keep list, or when R's signer key is no
//     longer reachable from genesis once the vouches and readmits signed by
//     Q's key (and not kept by Q) are cut.
//   - Q defeats R when Q hits R and R does not hit Q. A removal that hits
//     its remover back (two members removing each other on parallel
//     branches, or a counter-removal of the remover's chain) defeats
//     nothing: both count. No record content can be ground to pick a winner.
//   - Remembered removals (trust store: seen earlier) always count and
//     defeat every removal they hit, except removals remembered too.
//   - A removal counts unless it is defeated by a counting removal (grounded
//     labelling; removals left undecided by a cycle count, fail closed).
//     It must also be signable by its signer in the state where every other
//     counting removal applies except the ones it hits.
//
// So a removed key never creates valid membership again: its vouches and
// self-removals (keep lists included) are cut by its removal, and its only
// remaining effect is a counter-removal of its remover's chain on a machine
// that had not seen its removal.

type keyNode struct {
	id, fp string
	m      Member
	pub    sign.PublicKey
}

type installEdge struct {
	src, dst *keyNode
	rc       *record
}

type keyGraph struct {
	nodes map[string]*keyNode
	byID  map[string][]*keyNode
	roots []*keyNode
	out   map[*keyNode][]installEdge
	full  map[*keyNode]bool
}

func (g *keyGraph) node(m Member) *keyNode {
	if m.Signing == nil {
		return nil
	}
	p, err := PublicFrom(*m.Signing)
	if err != nil {
		return nil
	}
	k := m.MachineID + "\x00" + p.Fingerprint()
	if n := g.nodes[k]; n != nil {
		return n
	}
	n := &keyNode{id: m.MachineID, fp: p.Fingerprint(), m: m, pub: p}
	g.nodes[k] = n
	g.byID[n.id] = append(g.byID[n.id], n)
	return n
}

type signerHit struct {
	n *keyNode
	s signedfile.Sig
}

// signers returns the keys in reach that sign rc (verified).
func (r *resolver) signers(g *keyGraph, reach map[*keyNode]bool, rc *record) []signerHit {
	var out []signerHit
	seen := map[*keyNode]bool{}
	for _, s := range rc.sigs {
		for _, n := range g.byID[s.Signer] {
			if !reach[n] || seen[n] {
				continue
			}
			if r.verify(rc, s, n.pub) == nil {
				seen[n] = true
				out = append(out, signerHit{n, s})
			}
		}
	}
	return out
}

// graph builds the install graph: genesis keys, and an edge for every vouch
// or readmit (one whose removal exists) from each key that signs it.
func (r *resolver) graph(recs []*record) *keyGraph {
	g := &keyGraph{nodes: map[string]*keyNode{}, byID: map[string][]*keyNode{}, out: map[*keyNode][]installEdge{}, full: map[*keyNode]bool{}}
	for _, m := range r.g.Members {
		if n := g.node(m); n != nil {
			g.roots = append(g.roots, n)
			g.full[n] = true
		}
	}
	removalIDs := map[string]string{}
	for h, rr := range r.remembered {
		removalIDs[h] = rr.MachineID
	}
	for _, rc := range recs {
		if rc.typ == TypeRemoval {
			removalIDs[rc.hash] = rc.member.MachineID
		}
	}
	var inst []*record
	for _, rc := range recs {
		switch rc.typ {
		case TypeVouch:
			inst = append(inst, rc)
		case TypeReadmit:
			if removalIDs[rc.rec.(*Readmit).Removal] == rc.member.MachineID {
				inst = append(inst, rc)
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, rc := range inst {
			dst := g.node(rc.member)
			if dst == nil || g.full[dst] {
				continue
			}
			if len(r.signers(g, g.full, rc)) > 0 {
				g.full[dst] = true
				changed = true
			}
		}
	}
	for _, rc := range inst {
		dst := g.node(rc.member)
		if dst == nil {
			continue
		}
		for _, h := range r.signers(g, g.full, rc) {
			g.out[h.n] = append(g.out[h.n], installEdge{h.n, dst, rc})
		}
	}
	return g
}

func (g *keyGraph) reach(cut func(installEdge) bool) map[*keyNode]bool {
	seen := map[*keyNode]bool{}
	queue := append([]*keyNode(nil), g.roots...)
	for _, n := range queue {
		seen[n] = true
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, e := range g.out[n] {
			if seen[e.dst] || cut(e) {
				continue
			}
			seen[e.dst] = true
			queue = append(queue, e.dst)
		}
	}
	return seen
}

// rmArg is one way a removal may count: a removal record with one key that
// signs it, or a remembered removal (signer nil).
type rmArg struct {
	rc         *record
	hash       string
	tgtID      string
	tgtFP      string
	tgtMember  *Member
	keep       map[[2]string]bool
	signer     *keyNode
	sig        signedfile.Sig
	remembered bool
}

func (a *rmArg) targets(n *keyNode) bool {
	if n.id != a.tgtID {
		return false
	}
	if a.tgtMember != nil {
		return a.tgtMember.SameKey(n.m)
	}
	return a.tgtFP != "" && n.fp == a.tgtFP
}

func (a *rmArg) kept(rc *record) bool { return a.keep[[2]string{rc.path, rc.fhash}] }

type rmEval struct {
	r      *resolver
	g      *keyGraph
	reachs map[string]map[*keyNode]bool
}

// hits: v (a signed removal) needs something q removes.
func (e *rmEval) hits(q, v *rmArg) bool {
	if v.signer == nil {
		return false
	}
	if q.targets(v.signer) && !q.kept(v.rc) {
		return true
	}
	reach, ok := e.reachs[q.hash]
	if !ok {
		reach = e.g.reach(func(ed installEdge) bool { return q.targets(ed.src) && !q.kept(ed.rc) })
		e.reachs[q.hash] = reach
	}
	return !reach[v.signer]
}

func (e *rmEval) defeats(q, v *rmArg) bool {
	if q.hash == v.hash {
		return false
	}
	switch {
	case q.remembered:
		return !v.remembered && e.hits(q, v)
	case v.remembered:
		return false
	}
	return e.hits(q, v) && !e.hits(v, q)
}

// removals returns the removal records that count and, for the others, the
// reason ("" when no key that was ever a member signs it).
func (r *resolver) removals(recs []*record) ([]*record, map[*record]string) {
	why := map[*record]string{}
	g := r.graph(recs)
	ev := &rmEval{r: r, g: g, reachs: map[string]map[*keyNode]bool{}}
	fixed := map[string]*State{}
	excluded := map[*record]bool{}
	for {
		var args []*rmArg
		withVariant := map[string]bool{}
		for _, rc := range recs {
			if rc.typ != TypeRemoval || excluded[rc] {
				continue
			}
			rm := rc.rec.(*Removal)
			m := rm.Member
			keep := map[[2]string]bool{}
			for _, k := range rm.Keep {
				keep[[2]string{k.Path, k.Hash}] = true
			}
			_, remembered := r.remembered[rc.hash]
			for _, h := range r.signers(g, g.full, rc) {
				args = append(args, &rmArg{rc: rc, hash: rc.hash, tgtID: m.MachineID, tgtMember: &m, keep: keep,
					signer: h.n, sig: h.s, remembered: remembered})
				withVariant[rc.hash] = true
			}
		}
		hashes := make([]string, 0, len(r.remembered))
		for h := range r.remembered {
			hashes = append(hashes, h)
		}
		sort.Strings(hashes)
		for _, h := range hashes {
			if !withVariant[h] {
				rr := r.remembered[h]
				args = append(args, &rmArg{hash: h, tgtID: rr.MachineID, tgtFP: rr.SigningFP, remembered: true})
			}
		}
		// Grounded labelling: 0 undecided (counts), 1 in, 2 out.
		label := make([]int, len(args))
		attackers := make([][]int, len(args))
		for i, v := range args {
			if v.remembered {
				label[i] = 1
				continue
			}
			for j, q := range args {
				if ev.defeats(q, v) {
					attackers[i] = append(attackers[i], j)
				}
			}
		}
		for changed := true; changed; {
			changed = false
			for i := range args {
				if label[i] != 0 {
					continue
				}
				allOut := true
				for _, j := range attackers[i] {
					if label[j] == 1 {
						label[i] = 2
						changed = true
						break
					}
					if label[j] != 2 {
						allOut = false
					}
				}
				if label[i] == 0 && allOut {
					label[i] = 1
					changed = true
				}
			}
		}
		live := map[*record][]*rmArg{}
		var counting []*record
		for i, a := range args {
			if a.rc == nil || label[i] == 2 {
				continue
			}
			if len(live[a.rc]) == 0 {
				counting = append(counting, a.rc)
			}
			live[a.rc] = append(live[a.rc], a)
		}
		for _, a := range args {
			if a.rc != nil && len(live[a.rc]) == 0 && why[a.rc] == "" {
				why[a.rc] = "removal by removed machine " + a.signer.id + " ignored"
			}
		}
		// Each counting removal must be signable once the other counting
		// removals apply, except the ones it hits.
		failed := false
		for _, rc := range counting {
			own := live[rc]
			if own[0].remembered {
				continue
			}
			var rest []*record
			for _, q := range counting {
				hit := false
				for _, qa := range live[q] {
					if ev.hits(own[0], qa) {
						hit = true
						break
					}
				}
				if !hit {
					rest = append(rest, q)
				}
			}
			st := r.fixedState(fixed, recs, rest)
			var firstErr error
			ok := false
			for _, a := range own {
				_, err := st.CheckSigner(a.signer.id, rc.path, rc.fhash, func(p sign.PublicKey) error {
					if !p.Equal(a.signer.pub) {
						return errors.New("signedfile: signature does not verify")
					}
					return r.verify(rc, a.sig, p)
				})
				if err == nil {
					ok = true
					break
				}
				if firstErr == nil {
					firstErr = err
				}
			}
			if !ok {
				excluded[rc] = true
				why[rc] = reasonOf(rc.path, firstErr)
				if strings.Contains(why[rc], "was removed") {
					why[rc] = "removal by removed machine " + own[0].signer.id + " ignored"
				}
				failed = true
			}
		}
		if !failed {
			for _, rc := range counting {
				delete(why, rc)
			}
			return counting, why
		}
	}
}

func (r *resolver) fixedState(cache map[string]*State, recs, removals []*record) *State {
	hs := make([]string, 0, len(removals))
	for _, rc := range removals {
		hs = append(hs, rc.hash+"\x00"+rc.name)
	}
	sort.Strings(hs)
	k := strings.Join(hs, ",")
	if st, ok := cache[k]; ok {
		return st
	}
	st, _ := r.fixpoint(recs, removals)
	cache[k] = st
	return st
}
