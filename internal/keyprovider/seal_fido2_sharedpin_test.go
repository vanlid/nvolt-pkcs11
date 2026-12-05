package keyprovider

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

const (
	testFIDO2PIN = "135790"
	testPIVPIN   = "246800"
)

// sharedPINRig is a fake-authenticator setup for the shared-PIN setting
// (rc2 UX3-a): a blob sealed without the setting, then unsealed by devices
// that use the policy.
type sharedPINRig struct {
	t        *testing.T
	auth     *fakeAuthenticator
	blob     []byte
	src      types.KeySource
	pivPIN   string
	terminal bool
	answer   bool
	asked    int // FIDO2 PIN prompts
	confirms int // y/N questions
	saved    []string
	notes    []string
	policy   *sharedPINPolicy
}

func newSharedPINRig(t *testing.T, fido2PIN string) *sharedPINRig {
	t.Helper()
	r := &sharedPINRig{t: t, auth: newFakeAuthenticator(fido2PIN), pivPIN: testPIVPIN, terminal: true,
		src: types.KeySource{Source: sourcePKCS11, PinMode: "prompt", PQSealer: SealerFIDO2}}
	s, _ := newFIDO2Sealer(&libfido2Device{backend: &fakeCTAPBackend{auth: r.auth},
		readPIN: func() ([]byte, error) { return []byte(fido2PIN), nil }, notify: func(string) {}}, "m-shared", nil)
	blob, err := seal.SealSeed(s, fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	r.blob = blob
	r.policy = &sharedPINPolicy{
		keySource: func() (types.KeySource, error) { return r.src, nil },
		pkcs11PIN: func() []byte {
			if r.pivPIN == "" {
				return nil
			}
			return []byte(r.pivPIN)
		},
		interactive: func() bool { return r.terminal },
		confirm:     func(string) (bool, error) { r.confirms++; return r.answer, nil },
		save:        func(v string) error { r.saved = append(r.saved, v); r.src.FIDO2PIN = v; return nil },
	}
	return r
}

// unseal opens the blob with a fresh device (as each sealer of a command
// builds one) that answers FIDO2 PIN prompts with typed.
func (r *sharedPINRig) unseal(typed string) error {
	r.t.Helper()
	r.auth.pinsReceived = nil
	dev := &libfido2Device{
		backend: &fakeCTAPBackend{auth: r.auth},
		readPIN: func() ([]byte, error) { r.asked++; return []byte(typed), nil },
		notify:  func(m string) { r.notes = append(r.notes, m) },
		shared:  r.policy,
	}
	s, _ := newFIDO2Sealer(dev, "m-shared", nil)
	_, err := seal.UnsealSeed(s, r.blob)
	return err
}

func TestSharedPINOffPromptsAsToday(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	for _, v := range []string{types.FIDO2PINAsk, "bogus-future-value"} {
		r := newSharedPINRig(t, testFIDO2PIN)
		r.src.FIDO2PIN = v
		if err := r.unseal(testFIDO2PIN); err != nil {
			t.Fatal(err)
		}
		if r.asked != 1 || r.confirms != 0 || len(r.saved) != 0 {
			t.Fatalf("%q: asked %d, confirms %d, saved %v; want 1, 0, none", v, r.asked, r.confirms, r.saved)
		}
		if got := strings.Join(r.auth.pinsReceived, ","); got != testFIDO2PIN {
			t.Fatalf("%q: the key got PINs %q, want only the FIDO2 PIN", v, got)
		}
	}
}

func TestSharedPINEqualNoFIDO2Prompt(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	r := newSharedPINRig(t, testPIVPIN) // FIDO2 PIN == PIV PIN
	r.src.FIDO2PIN = types.FIDO2PINSameAsPKCS11
	if err := r.unseal("never-typed"); err != nil {
		t.Fatal(err)
	}
	if r.asked != 0 {
		t.Fatalf("FIDO2 PIN asked %d times, want 0", r.asked)
	}
	if len(r.auth.pinsReceived) != 1 || r.auth.pinsReceived[0] != testPIVPIN {
		t.Fatalf("the key got %q, want exactly one try with the PIV PIN", r.auth.pinsReceived)
	}
	if len(r.saved) != 0 || r.src.FIDO2PIN != types.FIDO2PINSameAsPKCS11 {
		t.Fatalf("setting changed: saved %v", r.saved)
	}
}

func TestSharedPINDiffersOneTryThenPrompt(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	r := newSharedPINRig(t, testFIDO2PIN)
	r.src.FIDO2PIN = types.FIDO2PINSameAsPKCS11
	if err := r.unseal(testFIDO2PIN); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.auth.pinsReceived, ","); got != testPIVPIN+","+testFIDO2PIN {
		t.Fatalf("the key got %q, want one PIV PIN try, then the typed FIDO2 PIN", got)
	}
	if r.asked != 1 {
		t.Fatalf("FIDO2 PIN asked %d times, want 1", r.asked)
	}
	if len(r.saved) != 1 || r.saved[0] != types.FIDO2PINAsk {
		t.Fatalf("saved %v, want the setting turned off once", r.saved)
	}
	notes := strings.Join(r.notes, "\n")
	if !strings.Contains(notes, "differs from the PIV PIN") || !strings.Contains(notes, "turned off") {
		t.Fatalf("user not told: %q", notes)
	}
	if strings.Contains(notes, "Wrong FIDO2 PIN; try again") {
		t.Fatalf("generic retry note after the shared try: %q", notes)
	}
	if strings.Contains(notes, testPIVPIN) || strings.Contains(notes, testFIDO2PIN) {
		t.Fatal("a PIN reached a message")
	}

	// Later in the same command: the PIV PIN is never tried again, even if
	// the setting were still on.
	r.src.FIDO2PIN = types.FIDO2PINSameAsPKCS11
	if err := r.unseal(testFIDO2PIN); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.auth.pinsReceived, ","); got != testFIDO2PIN {
		t.Fatalf("second unseal: key got %q, want only the typed FIDO2 PIN", got)
	}
}

// Wrong typed PINs after the shared try: still at most fido2PINAttempts
// tries in total, so a YubiKey never sees more wrong PINs in a row than
// without the setting.
func TestSharedPINTryCountsAgainstAttempts(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	r := newSharedPINRig(t, testFIDO2PIN)
	r.src.FIDO2PIN = types.FIDO2PINSameAsPKCS11
	if err := r.unseal("000000"); err == nil {
		t.Fatal("unseal with wrong PINs succeeded")
	}
	if n := len(r.auth.pinsReceived); n != fido2PINAttempts {
		t.Fatalf("the key got %d PIN tries, want %d", n, fido2PINAttempts)
	}
}

func TestSharedPINNoPIVPIN(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	cases := map[string]func(r *sharedPINRig){
		"no PIN accepted": func(r *sharedPINRig) { r.pivPIN = "" },
		"pin_mode none":   func(r *sharedPINRig) { r.src.PinMode = "none" },
		"not pkcs11":      func(r *sharedPINRig) { r.src.Source = "software" },
	}
	for name, mod := range cases {
		r := newSharedPINRig(t, testPIVPIN)
		r.src.FIDO2PIN = types.FIDO2PINSameAsPKCS11
		mod(r)
		if err := r.unseal(testPIVPIN); err != nil {
			t.Fatal(err)
		}
		if r.asked != 1 || r.confirms != 0 {
			t.Fatalf("%s: asked %d, confirms %d; want a normal prompt", name, r.asked, r.confirms)
		}
	}
}

func TestSharedPINQuestion(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	// Not a terminal: never asked, nothing saved.
	r := newSharedPINRig(t, testPIVPIN)
	r.terminal = false
	if err := r.unseal(testPIVPIN); err != nil {
		t.Fatal(err)
	}
	if r.confirms != 0 || len(r.saved) != 0 || r.asked != 1 {
		t.Fatalf("non-interactive: confirms %d, saved %v, asked %d", r.confirms, r.saved, r.asked)
	}

	// Terminal, answer no (the default): "ask" stored, normal prompt, not
	// asked again.
	r = newSharedPINRig(t, testPIVPIN)
	if err := r.unseal(testPIVPIN); err != nil {
		t.Fatal(err)
	}
	if r.confirms != 1 || strings.Join(r.saved, ",") != types.FIDO2PINAsk || r.asked != 1 {
		t.Fatalf("answer no: confirms %d, saved %v, asked %d", r.confirms, r.saved, r.asked)
	}
	r.policy.reset()
	if err := r.unseal(testPIVPIN); err != nil || r.confirms != 1 {
		t.Fatalf("asked again after no: %v (confirms %d)", err, r.confirms)
	}

	// Terminal, answer yes: stored and used at once.
	r = newSharedPINRig(t, testPIVPIN)
	r.answer = true
	if err := r.unseal("never-typed"); err != nil {
		t.Fatal(err)
	}
	if r.confirms != 1 || strings.Join(r.saved, ",") != types.FIDO2PINSameAsPKCS11 || r.asked != 0 {
		t.Fatalf("answer yes: confirms %d, saved %v, asked %d", r.confirms, r.saved, r.asked)
	}
}

// TestSharedPINRealSettingFile runs the real save (vault.SetLocalFIDO2PIN)
// and key-source load: a wrong shared PIN turns the setting off in
// machine-info.json, keeping every other field.
func TestSharedPINRealSettingFile(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	testhome.Set(t, t.TempDir())
	defer ForgetFIDO2PIN()
	if _, err := vault.InitializeMachine(""); err != nil {
		t.Fatal(err)
	}
	want := types.KeySource{Source: sourcePKCS11, Module: "/x.so", URI: "pkcs11:token=t;id=%01", PinMode: "env",
		PQSealer: SealerFIDO2, FIDO2PIN: types.FIDO2PINSameAsPKCS11}
	if err := saveKeySource(&want); err != nil {
		t.Fatal(err)
	}
	r := newSharedPINRig(t, testFIDO2PIN)
	r.policy.keySource = loadKeySource
	r.policy.save = vault.SetLocalFIDO2PIN
	if err := r.unseal(testFIDO2PIN); err != nil {
		t.Fatal(err)
	}
	got, err := loadKeySource()
	if err != nil {
		t.Fatal(err)
	}
	want.FIDO2PIN = types.FIDO2PINAsk
	if got != want {
		t.Fatalf("key source after the wrong shared PIN:\n got %+v\nwant %+v", got, want)
	}
	hp, _ := vault.GetHomePaths()
	raw, _ := os.ReadFile(hp.MachineInfo)
	if strings.Contains(string(raw), testPIVPIN) || strings.Contains(string(raw), testFIDO2PIN) {
		t.Fatal("a PIN was written to machine-info.json")
	}

	// A key source copied before the change and saved later in the same
	// command (as machine upgrade does) keeps the change.
	mi, _ := vault.LoadMachineInfo()
	stale := want
	stale.FIDO2PIN = types.FIDO2PINSameAsPKCS11
	mi.KeySource = &stale
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadKeySource(); got.FIDO2PIN != types.FIDO2PINAsk {
		t.Fatalf("stale save in the same command restored %q", got.FIDO2PIN)
	}
	// After the command (ForgetFIDO2PIN) a save writes what it is given.
	ForgetFIDO2PIN()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if got, _ := loadKeySource(); got.FIDO2PIN != types.FIDO2PINSameAsPKCS11 {
		t.Fatalf("after the command: %q", got.FIDO2PIN)
	}
}

// TestFIDO2PINFieldRoundTrip: key_source.fido2_pin survives a load/save of
// machine-info.json; an unknown value loads (and is treated as "ask").
func TestFIDO2PINFieldRoundTrip(t *testing.T) {
	for _, v := range []string{types.FIDO2PINSameAsPKCS11, types.FIDO2PINAsk, "something-newer"} {
		in := types.MachineInfo{ID: "m", KeySource: &types.KeySource{Source: "pkcs11", FIDO2PIN: v}}
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"fido2_pin":"`+v+`"`) {
			t.Fatalf("marshalled %s", b)
		}
		var out types.MachineInfo
		if err := json.Unmarshal(b, &out); err != nil || out.KeySource.FIDO2PIN != v {
			t.Fatalf("round trip %q: %v %+v", v, err, out.KeySource)
		}
	}
	b, _ := json.Marshal(types.KeySource{Source: "pkcs11"})
	if strings.Contains(string(b), "fido2_pin") {
		t.Fatalf("empty setting written: %s", b)
	}
}

func TestForgetFIDO2PINWipesPKCS11PIN(t *testing.T) {
	processPKCS11PIN.set([]byte(testPIVPIN))
	processSharedPIN.mu.Lock()
	processSharedPIN.used, processSharedPIN.asked = true, true
	processSharedPIN.mu.Unlock()
	ForgetFIDO2PIN()
	if processPKCS11PIN.get() != nil {
		t.Fatal("PKCS#11 PIN kept after ForgetFIDO2PIN")
	}
	if processSharedPIN.used || processSharedPIN.asked {
		t.Fatal("shared-PIN state kept after ForgetFIDO2PIN")
	}
}

// skipOnWindowsSharedPIN: the shared PIV/FIDO2 PIN flag exists only on the
// libfido2 path (Mac/Linux); on Windows the Windows Security dialog asks for
// the FIDO2 PIN and pqvolt never sees it.
func skipOnWindowsSharedPIN(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shared PIV/FIDO2 PIN is Mac/Linux only (Windows asks for the FIDO2 PIN itself)")
	}
}
