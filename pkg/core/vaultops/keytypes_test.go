package vaultops

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

func p384Machine(t *testing.T, id string, withPQ bool) *fixture {
	t.Helper()
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		m:  &types.MachineInfo{ID: id, PublicKey: pemOf(t, der), Fingerprint: hybrid.Fingerprint(der), Hostname: "h-" + id, KeyType: "p384"},
		ck: hybrid.NewSoftwareP384Key(priv),
	}
	if withPQ {
		addPQ(t, f)
	}
	return f
}

func rsaMachineBits(t *testing.T, id string, bits int, withPQ bool) *fixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		m: &types.MachineInfo{ID: id, PublicKey: pemOf(t, der), Fingerprint: hybrid.Fingerprint(der), Hostname: "h-" + id,
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		ck: hybrid.NewSoftwareRSAKey(priv),
		rk: priv,
	}
	if withPQ {
		addPQ(t, f)
	}
	return f
}

// RSA 3072/4096 machines: v1 (no pq) and v2 (pq) wraps round-trip.
func TestRSALargerKeysV1AndV2(t *testing.T) {
	for _, bits := range []int{3072, 4096} {
		for _, withPQ := range []bool{false, true} {
			v := newOrgVault(t, "proj")
			f := rsaMachineBits(t, "r", bits, withPQ)
			saveMachine(t, v, f.m)
			mk := masterKey(t)
			if err := v.WrapFor(f.m, "prod", mk, "r"); err != nil {
				t.Fatalf("rsa-%d pq=%v: %v", bits, withPQ, err)
			}
			got, err := v.Unwrap("prod", "r", f.ck, f.pq)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("rsa-%d pq=%v unwrap: %v", bits, withPQ, err)
			}
			w := readJSONMap(t, wrapPath(v, "prod", "r"))
			if withPQ != (w["version"] != nil) {
				t.Fatalf("rsa-%d pq=%v: wrap %v", bits, withPQ, w)
			}
		}
	}
}

func TestRSASmallKeyRefused(t *testing.T) {
	v := newOrgVault(t, "proj")
	for _, withPQ := range []bool{false, true} {
		f := rsaMachineBits(t, "small", 1024, withPQ)
		err := v.CheckWrappable(f.m)
		if err == nil || !strings.Contains(err.Error(), "small") || !strings.Contains(err.Error(), "RSA-1024 is too small") {
			t.Fatalf("pq=%v: want size refusal, got %v", withPQ, err)
		}
		if err := v.WrapFor(f.m, "prod", masterKey(t), "x"); err == nil {
			t.Fatal("WrapFor accepted RSA-1024")
		}
	}
}

func TestP384WrapUnwrapAndMarker(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := p384Machine(t, "e384", true)
	if err := v.AddMachine(f.m); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(markerPath(v)); err != nil || !bytes.Equal(b, model.MarkerContent(false)) {
		t.Fatalf("marker not written for p384 (%v)", err)
	}
	mk := masterKey(t)
	if err := v.WrapFor(f.m, "prod", mk, "e384"); err != nil {
		t.Fatal(err)
	}
	w := loadV2(t, wrapPath(v, "prod", "e384"))
	if w.Classical.Alg != "p384-ecdh" || w.Version != 2 || w.Scheme != model.SchemeV2 {
		t.Fatalf("wrap %+v", w)
	}
	got, err := v.Unwrap("prod", "e384", f.ck, f.pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("unwrap: %v", err)
	}
	// binds project/env
	other := v
	other.Project = "other"
	if _, err := other.Unwrap("prod", "e384", f.ck, f.pq); err == nil {
		t.Fatal("p384 wrap opened under another project")
	}
	// a p256 key cannot open it (clear alg mismatch)
	p := p256Machine(t, "x", true)
	if _, err := v.Unwrap("prod", "e384", p.ck, f.pq); err == nil || !strings.Contains(err.Error(), "does not match key type") {
		t.Fatalf("p256 key on p384 wrap: %v", err)
	}
}

func TestAddMachineMarkerForP384WithoutPQ(t *testing.T) {
	v := newOrgVault(t, "proj")
	if err := v.AddMachine(p384Machine(t, "e", false).m); err != nil {
		t.Fatal(err)
	}
	if !exists(markerPath(v)) {
		t.Fatal("marker not written for a pq-less p384 machine")
	}
}

func TestListMachinesAcceptsP384(t *testing.T) {
	v := newOrgVault(t, "proj")
	saveMachine(t, v, rsaMachine(t, "r1", false).m)
	saveMachine(t, v, p384Machine(t, "e384", true).m)
	ms, err := v.ListMachines()
	if err != nil || len(ms) != 2 {
		t.Fatalf("ListMachines: %v %v", ms, err)
	}
	for _, m := range ms {
		if m.ID == "e384" && (m.KeyType != "p384" || m.PQ == nil) {
			t.Fatalf("p384 fields lost: %+v", m)
		}
	}
}

func TestCheckWrappableP384(t *testing.T) {
	v := newOrgVault(t, "proj")
	if err := v.CheckWrappable(p384Machine(t, "ok", true).m); err != nil {
		t.Fatal(err)
	}
	// no pq block: allowed under policy v1 (classical-only), refused under hybrid
	nopq := p384Machine(t, "nopq", false)
	if err := v.CheckWrappable(nopq.m); err != nil {
		t.Fatalf("p384 without pq under v1: %v", err)
	}
	// key_type/curve mismatches
	asP256 := p384Machine(t, "as-p256", true)
	asP256.m.KeyType = "p256"
	asP384 := p256Machine(t, "as-p384", true)
	asP384.m.KeyType = "p384"
	asRSA := p384Machine(t, "as-rsa", true)
	asRSA.m.KeyType = ""
	p521key, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&p521key.PublicKey)
	p521 := p384Machine(t, "p521", true)
	p521.m.PublicKey = pemOf(t, der)
	unknown := p384Machine(t, "unknown-kt", true)
	unknown.m.KeyType = "p521"
	for _, f := range []*fixture{asP256, asP384, asRSA, p521, unknown} {
		err := v.CheckWrappable(f.m)
		if err == nil || !strings.Contains(err.Error(), f.m.ID) {
			t.Fatalf("%s: want refusal naming the machine, got %v", f.m.ID, err)
		}
	}
	if exists(markerPath(v)) {
		t.Fatal("checks must not write the marker")
	}
}

func TestNoDowngradeP384(t *testing.T) {
	v := newOrgVault(t, "proj")
	e := p384Machine(t, "e1", true)
	saveMachine(t, v, e.m)
	if err := v.WrapFor(e.m, "dev", masterKey(t), "e1"); err != nil {
		t.Fatal(err)
	}
	e.m.PQ = nil
	saveMachine(t, v, e.m)
	if err := v.WrapFor(e.m, "prod", masterKey(t), "e1"); err == nil || !strings.Contains(err.Error(), "machine e1 previously had a v2 wrap") {
		t.Fatalf("p384 that lost its pq block: %v", err)
	}
	if exists(wrapPath(v, "prod", "e1")) {
		t.Fatal("downgrade wrote a wrap")
	}
}

// p384Golden is a fixed p384-ecdh wrap (Go-only; not a cross-app vector, the
// apps' vector suite stays at 4). It pins the wire format: classical_ct is the
// 97-byte uncompressed ephemeral point and c (48 bytes) goes into the same
// HKDF-SHA256 combiner as p256.
func TestP384Golden(t *testing.T) {
	priv, err := ecdh.P384().NewPrivateKey(mustB64(t, p384GoldenScalar))
	if err != nil {
		t.Fatal(err)
	}
	pq, _, err := hybrid.NewMLKEMKeyFromSeed(mustB64(t, p384GoldenSeed))
	if err != nil {
		t.Fatal(err)
	}
	v := newOrgVault(t, "proj")
	p := wrapPath(v, "prod", "golden-384")
	if err := os.MkdirAll(dirOf(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(p384GoldenWrap), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := v.Unwrap("prod", "golden-384", hybrid.NewSoftwareP384Key(priv), pq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, mustB64(t, p384GoldenMaster)) {
		t.Fatalf("golden master key mismatch")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dirOf(p string) string { return filepath.Dir(p) }

const (
	p384GoldenScalar = "YEOi/hC6CPbQM59IjhxE/WqyZSjxITSwe/48cQykltsXnq+tboYH4U1xitUrww6L"
	p384GoldenSeed   = "Eoj4pZX8EPAN7lf98ttsyM6FDXc3bUy4UAkblYEg8xq3kgyk+C3FuxIlbuokFku88MvkmybuSyKyNMx55I2jXA=="
	p384GoldenMaster = "xSs2/glW9F49YYF1uC11/ELGAtI3FStzKh0+lETJL2g="
	p384GoldenWrap   = `{
  "version": 2,
  "scheme": "hybrid-v1",
  "machine_id": "golden-384",
  "classical": {
    "alg": "p384-ecdh",
    "public_key_fingerprint": "SHA256:oufB+D9L9+2eZY+4aY7XBb9Is6wTYt2y55PPg3MDScY=",
    "ct": "BPcs8qZ9NwIdVlEP+0QL6EjcsmonhzmNYCOC4Gb00wtdfK34WSfvz7TofcCFW9/UISjSkYaaySlYPwRC4Vy0LyAhEfc0FzqO6XEBEK195UmDAxFX8Cj53C0Q3kxb76mqrQ=="
  },
  "pq": {
    "alg": "ml-kem-768",
    "public_key_fingerprint": "SHA256:LpiSvd4pG7SzRB+V+Dc7uec41VMMpVSPMIwE8lsgdJw=",
    "ct": "fA7cDoSvr9qUGJ4A/8XSEmnQgo9ADvikWU0wFEDwUvEKqX7XWteuL5zcxQ+U0HArxP9XCg7RC4Th9+n7BNZx2jGyUP6tPb6rRrckbGlA+S34gWoHjIEBM0sd992jBECP8iwM31w+zfscZLiXKSlpJSXr6Vm1+2oDmZs+h8QNMwWKJyWg7465xARf/FFEIz1h4En6/mBxtgmmFwNNHNr1ITsQ+N7vl5oUR+wPSNL/6zwZXA+PSZxghVk0ZMrrCDc4Cu40Yi6lx2d93B+rHTbisXSWFdNmy1X9Sc90pqCQqMzvWPv/nxZsLjp5wgaR+G/rwJHeqaZ0ahAk/q6ksaBLQXFGinS1OA9eNF3zxnl2GPt6XUtfmqMRTAhfqz2pKg7/wn2wa7IfE/DzyZHCh1fjF9Ey5qPgGXHxbOftX1/VpmzmBl/X4qsA32xRs7da92Trtnyf4xeyV+BE8cgg179d7d+s3yv1Hm0MLqmc+B6nd7KeHWcZ+zGCO3liRLr45TEu/jWcvU61FFOCQioqgwtcVjWvu208NOpRVzlFZhOqsPqwD3/d+V6zQj271TTXmc/QlB4MtVKSl2MVs5Kksg23CgcsQsPy7xOFIseBEJFg7xKYJAmfCaV2pYgpjkzsl1bn7ub/2EX7BYtMBLt6Ivk0P8cTYa+0XdQWd26y87Rm00iwuSO+NwtrQ5E3D/wrnKTtVVcy4MqxZ1nnIdnaoMZYKa434SNlLXQgt7ue0EtTY1uR+lS8683Z+ASgEp7po5PzVTa3GpSfJd/RjArQvvIl235WlGGFFR4ivDEBWb7cU3yYVfuspSJAEwXaMWQCz7LIAwF1deeyIfoqm+eQOzVUpXQd85YWOXUDL2FnjQNWb46/IcVNu7NPzgxUHMd0JerQ5WM7gA7twpIxaRuWD9yaJ1pGEN5sREdsFqyyiBHxCJvlnUwqeyVIb3/bJUW9K7p+Q771MnnQPmIe7Ex09Mf8YAhcXNKusgyxe4virbUqkZtcojzokwBlVG3c4nH9mGLeFeAWQs8x+fktKh3RB3WYJsltvMob+L9K2bq9iJRMgbai7biwGTVwztw4QO027QO4aHpVKZBwkS9KHckn1EjoTC5Lu7KbXpQQhWfC4MrQd7EaCxzErsQaZI3dAnWaSndU21jeYQyJ9bUeiTNKM8Tn6iuTZILprS/uvVmbKLRJC8Ogqnck76VAj/9bstFrN1di3e5L7pMLrUrLOj+YxjYWAjTGjO6QsZKTKxi1gIRs5+Uj6Y6guOCY3j/3KKKDAB68gB/XLHIsNvjw3y0QRgtp2HmwqKGi2aw0ukWQK5MzmL7daWQFS/e2JAsqZBvIh/Tbgy8vnPiJDoLpYAM93vBoWRpDvuF4jSoCcaeq0v2mSQCIfliQwtUlRJkdBmH6kNOxXNy/TK9FOB0oKWmUId8Rdb8iUEOfnhJm/F/Z3ohXbog="
  },
  "nonce": "gusSkgJjyO9ZoSoO",
  "wrapped_key": "kSokKaxgCKUiU46knGlVQ8yt67XhvfFLbBVoduSRaZDM6eWxAZ82TmYuB3nyNY85",
  "granted_by": "golden-384",
  "granted_at": "0001-01-01T00:00:00Z"
}`
)

func ecMachine(t *testing.T, id, kt string, withPQ bool) *fixture {
	t.Helper()
	curves := map[string]ecdh.Curve{"p256": ecdh.P256(), "p384": ecdh.P384(), "p521": ecdh.P521(), "x25519": ecdh.X25519()}
	news := map[string]func(*ecdh.PrivateKey) hybrid.ClassicalKey{"p256": hybrid.NewSoftwareP256Key, "p384": hybrid.NewSoftwareP384Key,
		"p521": hybrid.NewSoftwareP521Key, "x25519": hybrid.NewSoftwareX25519Key}
	priv, err := curves[kt].GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		m:  &types.MachineInfo{ID: id, PublicKey: pemOf(t, der), Fingerprint: hybrid.Fingerprint(der), Hostname: "h-" + id, KeyType: kt},
		ck: news[kt](priv),
	}
	if withPQ {
		addPQ(t, f)
	}
	return f
}

func TestNewECSchemesInVault(t *testing.T) {
	for kt, alg := range map[string]string{"p521": "p521-ecdh", "x25519": "x25519"} {
		t.Run(kt, func(t *testing.T) {
			v := newOrgVault(t, "proj")
			f := ecMachine(t, "e-"+kt, kt, true)
			if err := v.AddMachine(f.m); err != nil {
				t.Fatal(err)
			}
			if !exists(markerPath(v)) {
				t.Fatal("marker not written")
			}
			mk := masterKey(t)
			if err := v.WrapFor(f.m, "prod", mk, f.m.ID); err != nil {
				t.Fatal(err)
			}
			if w := loadV2(t, wrapPath(v, "prod", f.m.ID)); w.Classical.Alg != alg {
				t.Fatalf("alg %q", w.Classical.Alg)
			}
			got, err := v.Unwrap("prod", f.m.ID, f.ck, f.pq)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("unwrap: %v", err)
			}
			// pq-less: classical-only under policy v1
			nopq := ecMachine(t, "nopq", kt, false)
			if err := v.CheckWrappable(nopq.m); err != nil {
				t.Fatalf("pq-less %s: %v", kt, err)
			}
			// declared type must match the SPKI
			mis := ecMachine(t, "mis", kt, true)
			mis.m.KeyType = "p256"
			if err := v.CheckWrappable(mis.m); err == nil || !strings.Contains(err.Error(), "key_type p256 but public key is") {
				t.Fatalf("mismatch: %v", err)
			}
		})
	}
}
