package keyprovider

import (
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

// fakeTokenKeys is a token for classifyTokenKey: listed keys (what KeyByID
// and KeysOnToken see) and raw objects by id (what KeyClassByID and
// ECPublicKeyByID read), so a key the listing misses can still be found.
type fakeTokenKeys struct {
	listed  []pkcs11.KeyInfo
	objects map[byte]uintptr // CKA_ID -> CKK_*
	curve   map[byte]string  // CKA_ID -> keytype of the EC curve
}

func (f fakeTokenKeys) KeyByID(_ string, id []byte) (pkcs11.KeyInfo, error) {
	for _, k := range f.listed {
		if string(k.ID) == string(id) {
			return k, nil
		}
	}
	return pkcs11.KeyInfo{}, errors.New("not listed")
}

func (f fakeTokenKeys) KeyClassByID(id []byte) (uintptr, bool) {
	if len(id) != 1 {
		return 0, false
	}
	ckk, ok := f.objects[id[0]]
	return ckk, ok
}

func (f fakeTokenKeys) ECPublicKeyByID(id []byte) (pkcs11.Curve, []byte, []byte, error) {
	if kt, ok := f.curve[id[0]]; ok {
		c, _ := pkcs11.CurveByKeyType(kt)
		return c, nil, nil, nil
	}
	return pkcs11.Curve{}, nil, nil, errors.New("CKA_EC_PARAMS unreadable")
}

func (f fakeTokenKeys) KeysOnToken(string) []pkcs11.KeyInfo { return f.listed }

const openSCModule = `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll`

func TestClassifyTokenKey(t *testing.T) {
	p256At24 := pkcs11.KeyInfo{ID: []byte{0x24}, KeyType: "p256", Bits: 256}
	rsaAt03 := pkcs11.KeyInfo{ID: []byte{0x03}, KeyType: "rsa", Bits: 2048}
	for _, c := range []struct {
		name     string
		tok      fakeTokenKeys
		id       byte
		wantKT   string
		wantBits int
		wantErr  []string // substrings; nil: success
		noKey    bool     // the error is ErrNoTokenKey
	}{
		{name: "listed EC", tok: fakeTokenKeys{listed: []pkcs11.KeyInfo{rsaAt03, p256At24}}, id: 0x24, wantKT: "p256", wantBits: 256},
		{name: "listed RSA", tok: fakeTokenKeys{listed: []pkcs11.KeyInfo{rsaAt03}}, id: 0x03, wantKT: "rsa", wantBits: 2048},
		// The listing misses the key (e.g. its curve was hidden): the private
		// object's CKA_KEY_TYPE and the EC params decide, never "RSA".
		{name: "unlisted EC private object", tok: fakeTokenKeys{objects: map[byte]uintptr{0x24: pkcs11.CKK_EC}, curve: map[byte]string{0x24: "p256"}}, id: 0x24, wantKT: "p256", wantBits: 256},
		{name: "listed as curve hidden", tok: fakeTokenKeys{listed: []pkcs11.KeyInfo{{ID: []byte{0x24}, KeyType: pkcs11.KeyTypeECHidden}},
			objects: map[byte]uintptr{0x24: pkcs11.CKK_EC}, curve: map[byte]string{0x24: "p384"}}, id: 0x24, wantKT: "p384", wantBits: 384},
		{name: "unlisted RSA object", tok: fakeTokenKeys{objects: map[byte]uintptr{0x03: pkcs11.CKK_RSA}}, id: 0x03, wantKT: "rsa"},
		{name: "unlisted EC, curve unreadable", tok: fakeTokenKeys{objects: map[byte]uintptr{0x24: pkcs11.CKK_EC}}, id: 0x24,
			wantErr: []string{"is an EC key, but its curve cannot be read"}},
		{name: "unlisted other type", tok: fakeTokenKeys{objects: map[byte]uintptr{0x24: 0x40}}, id: 0x24,
			wantErr: []string{"cannot use", "key type 0x40"}},
		// The PC case: id=%18 on a YubiKey whose slot 95 key is id 24.
		{name: "no key with that id (PIV)", tok: fakeTokenKeys{listed: []pkcs11.KeyInfo{rsaAt03, p256At24}}, id: 0x18, noKey: true,
			wantErr: []string{`no key with id 18 on token "nvolt"`, "id 03 (RSA-2048, PIV slot 9d)", "id 24 (EC P-256, PIV slot 95)",
				"pkcs11:token=nvolt;id=%03;type=private", "slot 95 = id 24"}},
		{name: "empty token", tok: fakeTokenKeys{}, id: 0x18, noKey: true, wantErr: []string{"no key with id 18", "no key is visible"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			kt, bits, err := classifyTokenKey(c.tok, openSCModule, "nvolt", []byte{c.id})
			if c.wantErr == nil {
				if err != nil || kt != c.wantKT || bits != c.wantBits {
					t.Fatalf("= %q, %d, %v; want %q, %d", kt, bits, err, c.wantKT, c.wantBits)
				}
				return
			}
			if err == nil {
				t.Fatalf("= %q, %d; want an error", kt, bits)
			}
			if strings.Contains(err.Error(), "RSA private key") {
				t.Errorf("guessed RSA: %v", err)
			}
			for _, w := range c.wantErr {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error lacks %q: %v", w, err)
				}
			}
			if errors.Is(err, ErrNoTokenKey) != c.noKey {
				t.Errorf("errors.Is(ErrNoTokenKey) = %v, want %v", !c.noKey, c.noKey)
			}
		})
	}
}

// OpenSC's PIV ids (pkcs15-piv.c prkeys[]): "05".."24" for slots 82..95,
// decimal-looking strings parsed as hex.
func TestPIVSlotIDs(t *testing.T) {
	for id, slot := range map[byte]string{0x01: "9a", 0x02: "9c", 0x03: "9d", 0x04: "9e",
		0x05: "82", 0x09: "86", 0x10: "87", 0x18: "8f", 0x19: "90", 0x20: "91", 0x24: "95"} {
		if got := pkcs11.PIVSlotForID([]byte{id}); got != slot {
			t.Errorf("PIVSlotForID(%02x) = %q, want %q", id, got, slot)
		}
	}
	for _, id := range []byte{0x00, 0x0a, 0x0f, 0x1a, 0x25} {
		if got := pkcs11.PIVSlotForID([]byte{id}); got != "" {
			t.Errorf("PIVSlotForID(%02x) = %q, want none", id, got)
		}
	}
	if len(pkcs11.PIVSlots) != 24 {
		t.Errorf("%d PIV slots, want 24", len(pkcs11.PIVSlots))
	}
}
