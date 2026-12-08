package cli

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/types"
)

// `pqvolt machine forget` planning (rc2 item 26): planForget decides, from a
// snapshot of what is on this computer (forgetState, gathered by
// gatherForget), exactly which key material it deletes, which references it
// only drops, and what it never touches. It does no I/O, so every rule here
// is unit-tested (forget_plan_test.go).

// forgetKind is the kind of a planned item.
type forgetKind string

const (
	kindTokenKey    forgetKind = "token key"          // key pair on a PKCS#11 token
	kindSealKey     forgetKind = "token seal key"     // tpm sealer AES key(s) on a token
	kindSealedSeed  forgetKind = "sealed seed"        // ~/.nvolt/pq/<id>.sealed[.prev|.new]
	kindKeychain    forgetKind = "keychain item"      // login keychain nvolt-pq/<id>
	kindSEKey       forgetKind = "Secure Enclave key" // ~/.nvolt/se/<id>.key
	kindPrivateKey  forgetKind = "private key file"   // ~/.nvolt/private_key.pem (pqvolt's own copy)
	kindKeyFileRef  forgetKind = "key file reference" // the private_key.pem guard of a --privkey machine
	kindKeyFile     forgetKind = "key file"           // a --privkey (SSH) key file: never touched
	kindFIDO2       forgetKind = "FIDO2 credential"   // on the security key: never touched
	kindPIV         forgetKind = "PIV key"            // YubiKey/PIV slot: never touched
	kindMachineInfo forgetKind = "machine info"       // ~/.nvolt/machines/machine-info.json
	kindRetired     forgetKind = "retired key record" // ~/.nvolt/retired/<id>.json
	kindTokenBackup forgetKind = "token store backup" // ~/.nvolt/pkcs11.backup-*: never touched
	kindNote        forgetKind = "note"
)

// forgetAction is what forget does with an item.
type forgetAction int

const (
	forgetDelete forgetAction = iota // deleted / destroyed
	forgetUnref                      // only pqvolt's local reference goes; the hardware is untouched
	forgetKeep                       // shown, never touched
)

// forgetItem is one line of the plan.
type forgetItem struct {
	Kind   forgetKind
	Action forgetAction
	What   string // what it is (path, token object)
	Why    string // why it is kept / only unreferenced
	Path   string // file or directory to delete (file kinds)
	// Token is what ForgetTokenObjects destroys (kindTokenKey/kindSealKey).
	Token *keyprovider.TokenForget
	// ThenGuard: after deleting private_key.pem, put the key-file guard
	// folder naming this key file there (a key-file machine whose PEM copy
	// goes: older builds must still see an initialized machine).
	ThenGuard string
	// PQOld marks old post-quantum material (a replaced seed or sealing
	// key): --retired refuses it while a vault still lists an older pq key.
	PQOld bool
}

// forgetPlan is the full plan for one machine.
type forgetPlan struct {
	ID      string
	Retired bool
	Current bool // ID is this computer's identity (machine-info.json)
	Items   []forgetItem
}

func (p forgetPlan) count(a forgetAction) int {
	n := 0
	for _, it := range p.Items {
		if it.Action == a {
			n++
		}
	}
	return n
}

// empty reports a plan that changes nothing.
func (p forgetPlan) empty() bool { return p.count(forgetDelete) == 0 && p.count(forgetUnref) == 0 }

// hasPQOld reports whether the plan deletes old post-quantum material.
func (p forgetPlan) hasPQOld() bool {
	for _, it := range p.Items {
		if it.PQOld && it.Action == forgetDelete {
			return true
		}
	}
	return false
}

// privKeyState is what ~/.nvolt/private_key.pem is.
type privKeyState int

const (
	pkNone  privKeyState = iota // absent
	pkGuard                     // the directory guard of a key-file machine
	pkMatch                     // a key file holding the machine's key
	pkOther                     // a file with another (or unreadable) key
)

// forgetState is the snapshot planForget works on.
type forgetState struct {
	ID      string
	Retired bool // --retired: only material the current identity no longer uses
	Root    string
	// Current is ~/.nvolt/machines/machine-info.json (nil: none).
	Current *types.MachineInfo
	// Record is ~/.nvolt/retired/<id>.json (nil: none).
	Record     *retiredRecord
	RecordPath string
	// PublicKey is the machine's public key (PEM) from machine-info, the
	// record or a vault: a token key pair is destroyed only if it has it.
	PublicKey string
	// PrivateKey is ~/.nvolt/private_key.pem and what it holds.
	PrivateKey      string
	PrivateKeyState privKeyState
	// Sealed maps the existing sealed seed files (<id>.sealed and its .prev,
	// .new) to the sealer named in their header ("" if unreadable).
	Sealed map[string]string
	// SEBlob is ~/.nvolt/se/<id>.key when it exists.
	SEBlob string
	// Keychain: the login keychain holds nvolt-pq/<id>; KeychainErr when
	// that could not be checked (locked keychain).
	Keychain    bool
	KeychainErr error
	// MachineInfoPath is ~/.nvolt/machines/machine-info.json.
	MachineInfoPath string
	// Backups are ~/.nvolt/pkcs11.backup-* folders (token store copies).
	Backups []string
}

// planForget is the pure planner of `machine forget`.
func planForget(st forgetState) forgetPlan {
	p := forgetPlan{ID: st.ID, Retired: st.Retired}
	p.Current = st.Current != nil && st.Current.ID == st.ID
	add := func(it forgetItem) { p.Items = append(p.Items, it) }
	spki := spkiOf(st.PublicKey)
	sealCur, sealOld := keyprovider.SealKeyLabels(st.ID)

	var cur *types.KeySource
	if p.Current {
		cur = st.Current.KeySource
	}
	if st.Retired {
		return planRetired(st, p, cur, spki, sealCur, sealOld)
	}

	// --- full: every key source this computer knows for the machine ---
	var srcs []types.KeySource
	if cur != nil {
		srcs = append(srcs, *cur)
	}
	if st.Record != nil {
		for _, r := range st.Record.Sources {
			srcs = append(srcs, r.KeySource)
		}
	}
	sealDone := map[string]bool{} // module|token that got the seal labels
	keyDone := map[string]bool{}  // token|id already planned
	fido2, keyFiles := false, map[string]bool{}
	for _, s := range srcs {
		if s.PQSealer == keyprovider.SealerFIDO2 {
			fido2 = true
		}
		if s.Path != "" {
			keyFiles[s.Path] = true
		}
		if s.Source != sourcePKCS11 {
			continue
		}
		token, id, err := keyprovider.ParsePKCS11URI(s.URI)
		if err != nil {
			add(forgetItem{Kind: kindNote, Action: forgetKeep, What: fmt.Sprintf("token key %s", s.URI), Why: fmt.Sprintf("unreadable PKCS#11 URI (%v); not touched", err)})
			continue
		}
		k := token + "|" + string(id)
		if keyDone[k] {
			continue
		}
		keyDone[k] = true
		if keyprovider.IsPIVToken(s.Module, pkcs11.TokenIdentity{Label: token}) {
			add(forgetItem{Kind: kindPIV, Action: forgetUnref, What: tokenObjectName(token, id),
				Why: "PIV card / YubiKey: the slot is untouched (managing it is the owner's job, e.g. ykman); only pqvolt's reference goes"})
			continue
		}
		tf := &keyprovider.TokenForget{Src: s}
		if spki != nil {
			tf.KeyID, tf.KeySPKI = id, spki
			add(forgetItem{Kind: kindTokenKey, Action: forgetDelete, What: tokenObjectName(token, id) + " (only if it holds this machine's public key)", Token: tf})
		} else {
			add(forgetItem{Kind: kindTokenKey, Action: forgetKeep, What: tokenObjectName(token, id), Why: "this machine's public key is not known here, so the key pair cannot be checked; not destroyed"})
		}
		if sk := s.Module + "|" + token; !sealDone[sk] {
			sealDone[sk] = true
			add(forgetItem{Kind: kindSealKey, Action: forgetDelete, What: fmt.Sprintf("%s and %s on token %q (if present)", sealCur, sealOld, token),
				Token: &keyprovider.TokenForget{Src: s, SealLabels: []string{sealCur, sealOld}}})
		}
	}
	for _, suf := range []string{"", ".prev", ".new"} {
		sealer, ok := st.Sealed[suf]
		if !ok {
			continue
		}
		path := sealedPathIn(st.Root, st.ID) + suf
		add(forgetItem{Kind: kindSealedSeed, Action: forgetDelete, What: path, Path: path})
		if sealer == keyprovider.SealerFIDO2 {
			fido2 = true
		}
	}
	if st.Keychain {
		add(forgetItem{Kind: kindKeychain, Action: forgetDelete, What: "login keychain item nvolt-pq / " + st.ID})
	} else if st.KeychainErr != nil {
		add(forgetItem{Kind: kindKeychain, Action: forgetKeep, What: "login keychain item nvolt-pq / " + st.ID,
			Why: fmt.Sprintf("could not check the login keychain (%v); unlock it and run forget again", st.KeychainErr)})
	}
	if st.SEBlob != "" {
		add(forgetItem{Kind: kindSEKey, Action: forgetDelete, What: st.SEBlob + " (the key is unusable without it)", Path: st.SEBlob})
	}
	switch st.PrivateKeyState {
	case pkMatch:
		add(forgetItem{Kind: kindPrivateKey, Action: forgetDelete, What: st.PrivateKey + " (pqvolt's copy, in its config folder)", Path: st.PrivateKey})
	case pkGuard:
		if p.Current {
			add(forgetItem{Kind: kindKeyFileRef, Action: forgetUnref, What: st.PrivateKey + " (folder naming the referenced key file; not a key)", Path: st.PrivateKey})
		}
	case pkOther:
		if p.Current {
			add(forgetItem{Kind: kindPrivateKey, Action: forgetKeep, What: st.PrivateKey, Why: "does not hold this machine's key; not touched"})
		}
	}
	for _, kf := range sortedKeys(keyFiles) {
		add(forgetItem{Kind: kindKeyFile, Action: forgetKeep, What: kf, Why: "your key file (referenced in place with --privkey): never touched"})
	}
	if fido2 {
		add(forgetItem{Kind: kindFIDO2, Action: forgetKeep, What: "FIDO2 credential on the security key", Why: "on the YubiKey: never touched (remove it with the key's own tools if you want)"})
	}
	if p.Current {
		for _, b := range st.Backups {
			add(forgetItem{Kind: kindTokenBackup, Action: forgetKeep, What: b, Why: "copy of the whole token store (every key on it, old protection): delete it yourself when no longer needed"})
		}
	}
	if st.Record != nil && !p.empty() {
		add(forgetItem{Kind: kindRetired, Action: forgetDelete, What: st.RecordPath, Path: st.RecordPath})
	}
	if p.Current && st.MachineInfoPath != "" {
		add(forgetItem{Kind: kindMachineInfo, Action: forgetDelete, What: st.MachineInfoPath + " (this computer's identity)", Path: st.MachineInfoPath})
	}
	return p
}

// planRetired plans --retired: key material of the current identity that it
// no longer uses (an old backing left by rebind, the seed and sealing key a
// pq rotation replaced). The current key, seed and sealer are never in it.
func planRetired(st forgetState, p forgetPlan, cur *types.KeySource, spki []byte, sealCur, sealOld string) forgetPlan {
	add := func(it forgetItem) { p.Items = append(p.Items, it) }
	if !p.Current {
		return p
	}
	var curToken string
	var curID []byte
	if cur != nil && cur.Source == sourcePKCS11 {
		curToken, curID, _ = keyprovider.ParsePKCS11URI(cur.URI)
	}
	tpmSealer := cur != nil && cur.PQSealer == keyprovider.SealerTPM
	if st.Record != nil {
		done := map[string]bool{}
		for _, r := range st.Record.Sources {
			s := r.KeySource
			if s.Source != sourcePKCS11 {
				continue
			}
			token, id, err := keyprovider.ParsePKCS11URI(s.URI)
			if err != nil || done[token+"|"+string(id)] {
				continue
			}
			done[token+"|"+string(id)] = true
			name := tokenObjectName(token, id)
			switch {
			case curToken != "" && token == curToken && bytes.Equal(id, curID):
				add(forgetItem{Kind: kindTokenKey, Action: forgetKeep, What: name, Why: "the same token object as the current backing; not touched"})
			case keyprovider.IsPIVToken(s.Module, pkcs11.TokenIdentity{Label: token}):
				add(forgetItem{Kind: kindPIV, Action: forgetUnref, What: name,
					Why: "PIV card / YubiKey: the slot is untouched (managing it is the owner's job, e.g. ykman); only pqvolt's record of it goes"})
			case spki == nil:
				add(forgetItem{Kind: kindTokenKey, Action: forgetKeep, What: name, Why: "this machine's public key is not known here; not destroyed"})
			default:
				tf := &keyprovider.TokenForget{Src: s, KeyID: id, KeySPKI: spki}
				what := name + " (the old copy of this machine's key)"
				if !tpmSealer {
					// No tpm sealer now: a seal key left on the old token is unused.
					tf.SealLabels = []string{sealCur, sealOld}
					what += fmt.Sprintf(", and %s / %s there if present", sealCur, sealOld)
				}
				add(forgetItem{Kind: kindTokenKey, Action: forgetDelete, What: what, Token: tf})
			}
		}
	}
	// The sealing key a pq rotation replaced (<label>.old), on the current token.
	if tpmSealer && curToken != "" && !keyprovider.IsPIVToken(cur.Module, pkcs11.TokenIdentity{Label: curToken}) {
		add(forgetItem{Kind: kindSealKey, Action: forgetDelete, PQOld: true,
			What:  fmt.Sprintf("%s on token %q (the sealing key a rotation replaced, if present)", sealOld, curToken),
			Token: &keyprovider.TokenForget{Src: *cur, SealLabels: []string{sealOld}}})
	}
	for _, suf := range []string{".prev", ".new"} {
		if _, ok := st.Sealed[suf]; ok {
			path := sealedPathIn(st.Root, st.ID) + suf
			add(forgetItem{Kind: kindSealedSeed, Action: forgetDelete, What: path + " (a replaced or unpublished pq seed)", Path: path, PQOld: true})
		}
	}
	if st.PrivateKeyState == pkMatch && !pemNeeded(cur) {
		it := forgetItem{Kind: kindPrivateKey, Action: forgetDelete, What: st.PrivateKey + " (pqvolt's software copy; the machine now uses another backing)", Path: st.PrivateKey}
		if cur != nil && cur.Path != "" {
			it.ThenGuard = cur.Path
			it.What += "; replaced by the folder that names the key file, as rebind --privkey makes it"
		}
		add(it)
	}
	if st.Record != nil && !p.empty() {
		add(forgetItem{Kind: kindRetired, Action: forgetDelete, What: st.RecordPath, Path: st.RecordPath})
	}
	return p
}

// pemNeeded reports whether ~/.nvolt/private_key.pem is in use by src: it
// is the machine's key (a software machine without a key file), or it keys
// the software pq sealer (pq_sealer software without a key file path).
func pemNeeded(src *types.KeySource) bool {
	if src == nil {
		return true
	}
	if (src.Source == "" || src.Source == "software") && src.Path == "" {
		return true
	}
	return src.PQSealer == keyprovider.SealerSoftware && src.Path == ""
}

// tokenObjectName names a key pair on a token.
func tokenObjectName(token string, id []byte) string {
	return fmt.Sprintf("key pair id %x on token %q", id, token)
}

// sealedPathIn is keyprovider.SealedPath under root.
func sealedPathIn(root, id string) string { return filepath.Join(root, "pq", id+".sealed") }

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// describe prints the plan as the confirmation lists it.
func (p forgetPlan) describe() string {
	var b strings.Builder
	sections := []struct {
		a     forgetAction
		title string
	}{
		{forgetDelete, "Will delete:"},
		{forgetUnref, "Only pqvolt's local reference is removed (hardware untouched):"},
		{forgetKeep, "Not touched:"},
	}
	for _, s := range sections {
		first := true
		for _, it := range p.Items {
			if it.Action != s.a {
				continue
			}
			if first {
				fmt.Fprintln(&b, s.title)
				first = false
			}
			fmt.Fprintf(&b, "  - %s: %s\n", it.Kind, it.What)
			if it.Why != "" {
				fmt.Fprintf(&b, "      %s\n", it.Why)
			}
		}
	}
	return b.String()
}
