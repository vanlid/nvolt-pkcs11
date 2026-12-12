package release

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

var updateReleaseSigVectors = flag.Bool("update-release-sig-vectors", false, "rewrite testdata/vectors/release-sig/release-json-sig.json")

const releaseSigVectorFile = "../../../testdata/vectors/release-sig/release-json-sig.json"

// releaseSigVectors is the vector file: TEST-ONLY seeds, one release.json and
// cases (a release.json + release.json.sig + the family checking it).
type releaseSigVectors struct {
	Schema      string            `json:"schema"`
	Note        string            `json:"note"`
	Seeds       map[string]string `json:"seeds_b64"` // release, dev, other
	ReleaseJSON string            `json:"release_json"`
	Cases       []releaseSigCase  `json:"cases"`
}

type releaseSigCase struct {
	Name        string `json:"name"`
	Family      string `json:"family"`                 // release | dev: whose keys verify
	ReleaseJSON string `json:"release_json,omitempty"` // "" = the file's release_json
	Sig         string `json:"sig"`                    // release.json.sig content
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"` // substring of the refusal
}

func vectorKeys() map[string]*sign.PrivateKey {
	return map[string]*sign.PrivateKey{"release": testReleaseKey, "dev": testDevKey, "other": testOtherKey}
}

const vectorReleaseJSON = `{
  "schema": 2,
  "release": "v1.0.25.3-rc1",
  "channel": "rc",
  "base": "1.0.25.3",
  "build": 1234,
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "assets": [
    {"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "1111111111111111111111111111111111111111111111111111111111111111", "size": 1}
  ]
}
`

// buildReleaseSigVectors makes the vector cases from the TEST-ONLY keys.
// ML-DSA-65 signs deterministically, so the result is byte-stable.
func buildReleaseSigVectors(t *testing.T) releaseSigVectors {
	t.Helper()
	keys := vectorKeys()
	data := []byte(vectorReleaseJSON)
	sigOf := func(k *sign.PrivateKey, b []byte) string {
		s, err := SignReleaseJSON(k, b)
		if err != nil {
			t.Fatal(err)
		}
		return string(s)
	}
	good := sigOf(testReleaseKey, data)
	edit := func(sig string, f func(map[string]string)) string {
		return string(editSig(t, []byte(sig), f)) + "\n"
	}
	tampered := bytes.Clone(data)
	tampered[bytes.IndexByte(tampered, '1')] = '2' // "build": 2234
	// A real hybrid signature over another domain (v2 label) of the same
	// bytes, presented once honestly and once with the v1 label.
	v2, err := testReleaseKey.Sign(sigMessage("pqvolt/release-json/v2", data))
	if err != nil {
		t.Fatal(err)
	}
	asV1 := edit(good, func(j map[string]string) {
		j["ed25519"] = base64.StdEncoding.EncodeToString(v2.Ed25519)
		j["mldsa65"] = base64.StdEncoding.EncodeToString(v2.MLDSA65)
	})
	otherSig := sigOf(testReleaseKey, []byte("another file\n"))
	var other map[string]string
	_ = json.Unmarshal([]byte(otherSig), &other)

	seeds := map[string]string{}
	for name := range keys {
		seeds[name] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{map[string]byte{"release": 0x11, "dev": 0x22, "other": 0x33}[name]}, sign.SeedSize))
	}
	return releaseSigVectors{
		Schema:      "pqvolt-release-sig-vector/1",
		Note:        "TEST ONLY: the seeds are public. Signed message = label || 0x00 || release.json bytes; release.json.sig = one JSON line (format, label, key, ed25519, mldsa65). Regenerate: go test ./internal/selfupdate -run TestReleaseSigVectors -update-release-sig-vectors",
		Seeds:       seeds,
		ReleaseJSON: vectorReleaseJSON,
		Cases: []releaseSigCase{
			{Name: "good, release key, release family", Family: "release", Sig: good, OK: true},
			{Name: "good, dev key, dev family", Family: "dev", Sig: sigOf(testDevKey, data), OK: true},
			{Name: "tampered byte in release.json", Family: "release", ReleaseJSON: string(tampered), Sig: good, Error: "ed25519 signature does not verify"},
			{Name: "label field not v1", Family: "release", Sig: edit(good, func(j map[string]string) { j["label"] = "pqvolt/release-json/v2" }), Error: "label"},
			{Name: "signature over another label", Family: "release", Sig: asV1, Error: "does not verify"},
			{Name: "unknown format", Family: "release", Sig: edit(good, func(j map[string]string) { j["format"] = "pqvolt-release-sig/v2" }), Error: "format"},
			{Name: "unknown field", Family: "release", Sig: edit(good, func(j map[string]string) { j["note"] = "x" }), Error: "unknown field"},
			{Name: "ml-dsa-65 half missing", Family: "release", Sig: edit(good, func(j map[string]string) { delete(j, "mldsa65") }), Error: "malformed"},
			{Name: "ed25519 half missing", Family: "release", Sig: edit(good, func(j map[string]string) { j["ed25519"] = "" }), Error: "malformed"},
			{Name: "ed25519 half of another signature", Family: "release", Sig: edit(good, func(j map[string]string) { j["ed25519"] = other["ed25519"] }), Error: "ed25519 signature does not verify"},
			{Name: "ml-dsa-65 half of another signature", Family: "release", Sig: edit(good, func(j map[string]string) { j["mldsa65"] = other["mldsa65"] }), Error: "ml-dsa-65 signature does not verify"},
			{Name: "unknown key", Family: "release", Sig: sigOf(testOtherKey, data), Error: "does not trust"},
			{Name: "key field names a trusted key, signed by another", Family: "release", Sig: edit(sigOf(testOtherKey, data), func(j map[string]string) { j["key"] = testReleaseKey.Public().Fingerprint() }), Error: "does not verify"},
			{Name: "dev key, release family", Family: "release", Sig: sigOf(testDevKey, data), Error: "does not trust"},
			{Name: "release key, dev family", Family: "dev", Sig: good, Error: "does not trust"},
			{Name: "empty signature file", Family: "release", Sig: "", Error: "empty"},
		},
	}
}

func TestReleaseSigVectors(t *testing.T) {
	want := buildReleaseSigVectors(t)
	if *updateReleaseSigVectors {
		b, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(releaseSigVectorFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(releaseSigVectorFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(releaseSigVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v releaseSigVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	// The committed file is what this code produces (format + determinism).
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(v)
	if !bytes.Equal(wb, gb) {
		t.Fatal("vector file differs from what the code produces; regenerate only on a deliberate format change (-update-release-sig-vectors)")
	}
	// The seeds in the file are the keys the cases use.
	for name, k := range vectorKeys() {
		seed, _ := base64.StdEncoding.DecodeString(v.Seeds[name])
		fk, err := sign.NewKeyFromSeed(seed)
		if err != nil || !fk.Public().Equal(k.Public()) {
			t.Fatalf("seed %s", name)
		}
	}
	trusted := map[string][]sign.PublicKey{"release": trust(testReleaseKey), "dev": trust(testDevKey)}
	for _, c := range v.Cases {
		data := v.ReleaseJSON
		if c.ReleaseJSON != "" {
			data = c.ReleaseJSON
		}
		fp, err := VerifyReleaseJSON(trusted[c.Family], []byte(data), []byte(c.Sig))
		switch {
		case c.OK && err != nil:
			t.Errorf("%s: %v", c.Name, err)
		case c.OK && fp == "":
			t.Errorf("%s: no fingerprint", c.Name)
		case !c.OK && (!errors.Is(err, ErrBadReleaseSig) || !strings.Contains(err.Error(), c.Error)):
			t.Errorf("%s: err = %v, want %q", c.Name, err, c.Error)
		}
	}
}

// The signature file is one canonical line: fixed field order, no spaces.
func TestReleaseSigFormat(t *testing.T) {
	s, err := SignReleaseJSON(testReleaseKey, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^\{"format":"pqvolt-release-sig/v1","label":"pqvolt/release-json/v1","key":"SHA256:[A-Za-z0-9+/]{43}=","ed25519":"[A-Za-z0-9+/=]{88}","mldsa65":"[A-Za-z0-9+/=]+"\}\n$`)
	if !re.Match(s) || len(s) > MaxSigSize {
		t.Fatalf("sig = %.200s", s)
	}
	if _, err := VerifyReleaseJSON(trust(testReleaseKey), []byte("x"), append(bytes.Clone(s), []byte("{}")...)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := VerifyReleaseJSON(nil, []byte("x"), s); err == nil {
		t.Fatal("no trusted keys accepted")
	}
}

func TestSigningKeyFile(t *testing.T) {
	seed := bytes.Repeat([]byte{0x11}, sign.SeedSize)
	b := EncodeSigningKey(seed)
	k, err := ParseSigningKey(b)
	if err != nil || !k.Public().Equal(testReleaseKey.Public()) {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "x\ny\n", keyFileHeader + "\n", keyFileHeader + "\nAAAA\n", keyFileHeader + "\n" + base64.StdEncoding.EncodeToString(seed) + "\nextra\n"} {
		if _, err := ParseSigningKey([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigningKey(p); err == nil && runtime.GOOS != "windows" {
		t.Fatal("group/other-readable key accepted")
	}
}

// The compiled-in slots decode, and the two families never share a key.
func TestCompiledInKeys(t *testing.T) {
	seen := map[string]Family{}
	for fam, list := range map[Family][]TrustedKey{FamilyRelease: releaseKeys, FamilyDev: devKeys} {
		keys, err := DecodeKeys(list)
		if err != nil {
			t.Fatalf("%s: %v", fam, err)
		}
		for _, k := range keys {
			fp := k.Fingerprint()
			if f, ok := seen[fp]; ok {
				t.Fatalf("key %s is in both %s and %s", fp, f, fam)
			}
			seen[fp] = fam
			// No TEST-ONLY key ever goes into a slot.
			for _, tk := range vectorKeys() {
				if tk.Public().Equal(k) {
					t.Fatalf("%s slot holds a test key", fam)
				}
			}
		}
	}
	for fam, list := range map[Family][]TrustedKey{FamilyRelease: releaseKeys, FamilyDev: devKeys} {
		keys, err := KeysFor(fam)
		if (len(list) == 0) != (err != nil) || len(keys) != len(list) {
			t.Fatalf("KeysFor(%s) = %d keys, %v (slot holds %d)", fam, len(keys), err, len(list))
		}
	}
	if _, err := KeysFor("other"); err == nil {
		t.Fatal("unknown family")
	}
}

func TestGoLiteralRoundTrip(t *testing.T) {
	line := GoLiteral(testReleaseKey.Public())
	m := regexp.MustCompile(`^\{Ed25519: "([^"]+)", MLDSA65: "([^"]+)"\}, // (SHA256:\S+)$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("line = %.120s", line)
	}
	keys, err := DecodeKeys([]TrustedKey{{Ed25519: m[1], MLDSA65: m[2]}})
	if err != nil || !keys[0].Equal(testReleaseKey.Public()) || m[3] != keys[0].Fingerprint() {
		t.Fatal("round trip")
	}
	if _, err := DecodeKeys([]TrustedKey{{Ed25519: m[1], MLDSA65: m[1]}}); err == nil {
		t.Fatal("malformed key accepted")
	}
}

// oldDevKey is the PUBLIC half of the dev key retired in 25.3 (its private part
// was the GitHub secret DEV_RELEASE_SIGNING_KEY). It is only here so the test
// can prove it is no longer trusted.
var oldDevKey = TrustedKey{Ed25519: "RNIdXP52fFAZPtowtdr5HNmWBp0ZAICKXse3ePPpdAY=", MLDSA65: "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"}

// The compiled-in dev family is exactly the new, vault-held dev key (user
// ruling 2026-12-12: no dual-trust window): it decodes, it is not a release
// key, the retired dev key is gone, and a release.json signed by anything else
// is refused.
func TestCompiledDevKeys(t *testing.T) {
	if len(devKeys) != 1 {
		t.Fatalf("devKeys has %d keys, want only the new dev key", len(devKeys))
	}
	pubs, err := KeysFor(FamilyDev)
	if err != nil {
		t.Fatal(err)
	}
	old, err := DecodeKeys([]TrustedKey{oldDevKey})
	if err != nil {
		t.Fatalf("the retired dev key literal is malformed: %v", err)
	}
	if pubs[0].Fingerprint() == old[0].Fingerprint() {
		t.Fatal("the retired dev key is still trusted")
	}
	rel, err := KeysFor(FamilyRelease)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rel {
		if pubs[0].Fingerprint() == r.Fingerprint() {
			t.Fatalf("dev key %s is also a release key", r.Fingerprint())
		}
	}
	// Signed by a key outside the compiled list (a test key): refused; the
	// control shows the signature itself is fine.
	data := []byte(vectorReleaseJSON)
	sig, err := SignReleaseJSON(testDevKey, data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReleaseJSON(pubs, data, sig); err == nil {
		t.Fatal("a release.json signed by a key that is not compiled in was accepted")
	}
	if _, err := VerifyReleaseJSON(trust(testDevKey), data, sig); err != nil {
		t.Fatalf("control: the signature must verify with its own key: %v", err)
	}
	// A release signed by the retired dev key is refused: stands in with a
	// trust list of the retired key only against a new-key signature, and the
	// compiled list against a signature that is not the new key's.
	if _, err := VerifyReleaseJSON(old, data, sig); err == nil {
		t.Fatal("control: unrelated signature accepted by the retired key")
	}
}
