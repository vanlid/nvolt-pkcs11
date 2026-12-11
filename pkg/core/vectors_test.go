package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// vector mirrors testdata/vectors/README.md.
type vector struct {
	Schema      string `json:"schema"`
	TestOnly    bool   `json:"test_only"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Classical   struct {
		KeyType          string `json:"key_type"`
		PrivateKeyFormat string `json:"private_key_format"`
		PrivateKey       string `json:"private_key"`
		PublicKeySPKI    string `json:"public_key_spki_b64"`
	} `json:"classical"`
	PQ struct {
		Alg              string `json:"alg"`
		SeedB64          string `json:"seed_b64"`
		EncapsulationKey string `json:"encapsulation_key_b64"`
	} `json:"pq"`
	Context struct {
		MachineID   string `json:"machine_id"`
		Project     string `json:"project"`
		Environment string `json:"environment"`
	} `json:"context"`
	WrapFile       json.RawMessage `json:"wrap_file"`
	ExpectedMaster string          `json:"expected_master_key"`
}

func classicalKey(t *testing.T, v *vector) hybrid.ClassicalKey {
	t.Helper()
	switch v.Classical.PrivateKeyFormat {
	case "pem-pkcs1":
		blk, _ := pem.Decode([]byte(v.Classical.PrivateKey))
		if blk == nil {
			t.Fatal("bad PEM")
		}
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return hybrid.NewSoftwareRSAKey(k)
	case "p256-scalar-b64":
		raw, err := base64.StdEncoding.DecodeString(v.Classical.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ecdh.P256().NewPrivateKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		return hybrid.NewSoftwareP256Key(k)
	case "p384-scalar-b64", "p521-scalar-b64", "x25519-scalar-b64":
		raw, err := base64.StdEncoding.DecodeString(v.Classical.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if v.Classical.PrivateKeyFormat != v.Classical.KeyType+"-scalar-b64" {
			t.Fatalf("format %q for key type %q", v.Classical.PrivateKeyFormat, v.Classical.KeyType)
		}
		ck, err := hybrid.NewSoftwareECKey(v.Classical.KeyType, raw)
		if err != nil {
			t.Fatal(err)
		}
		return ck
	}
	t.Fatalf("unknown private_key_format %q", v.Classical.PrivateKeyFormat)
	return nil
}

func TestVectors(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "vectors", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 13 {
		t.Fatalf("want 13 vector files, found %d", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var v vector
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			if v.Schema != "nvolt-vector/1" {
				t.Fatalf("schema %q", v.Schema)
			}
			if !v.TestOnly || !strings.HasPrefix(v.Description, "TEST ONLY") {
				t.Fatal("vector must be marked test_only (its private keys are public)")
			}
			// classical-only vectors (classical-v1) carry no pq key: pq stays nil
			var pq hybrid.PQKey
			classicalOnly := strings.Contains(string(v.WrapFile), `"classical-v1"`)
			if classicalOnly != (v.PQ.SeedB64 == "") {
				t.Fatalf("pq key present=%v for classical-only=%v", v.PQ.SeedB64 != "", classicalOnly)
			}
			if !classicalOnly {
				seed, err := base64.StdEncoding.DecodeString(v.PQ.SeedB64)
				if err != nil {
					t.Fatal(err)
				}
				var pub []byte
				pq, pub, err = hybrid.NewMLKEMKeyFromSeed(seed)
				if err != nil {
					t.Fatal(err)
				}
				if base64.StdEncoding.EncodeToString(pub) != v.PQ.EncapsulationKey {
					t.Fatal("encapsulation key does not match seed")
				}
			}
			want, err := base64.StdEncoding.DecodeString(v.ExpectedMaster)
			if err != nil || len(want) != 32 {
				t.Fatalf("bad expected_master_key: %v", err)
			}

			// open the wrap file the way the CLI does: via a vault on disk
			dir := t.TempDir()
			wp := filepath.Join(dir, "wrapped_keys", v.Context.Environment, v.Context.MachineID+".json")
			if err := os.MkdirAll(filepath.Dir(wp), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(wp, v.WrapFile, 0o600); err != nil {
				t.Fatal(err)
			}
			vault := vaultops.Vault{
				MachinesDir:    filepath.Join(dir, "machines"),
				WrappedKeysDir: filepath.Join(dir, "wrapped_keys"),
				SecretsDir:     filepath.Join(dir, "secrets"),
				Project:        v.Context.Project,
			}
			got, err := vault.Unwrap(v.Context.Environment, v.Context.MachineID, classicalKey(t, &v), pq)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("master key mismatch")
			}

			// context binding: a different project, environment or machine ID
			// must fail. The same wrap file is placed where each variant reads it.
			ck := classicalKey(t, &v)
			place := func(env, id string) {
				t.Helper()
				p := filepath.Join(dir, "wrapped_keys", env, id+".json")
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, v.WrapFile, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			bad := vault
			bad.Project = v.Context.Project + "x"
			if _, err := bad.Unwrap(v.Context.Environment, v.Context.MachineID, ck, pq); err == nil {
				t.Fatal("unwrap succeeded under a different project")
			}
			otherEnv := v.Context.Environment + "x"
			place(otherEnv, v.Context.MachineID)
			if _, err := vault.Unwrap(otherEnv, v.Context.MachineID, ck, pq); err == nil {
				t.Fatal("unwrap succeeded under a different environment")
			}
			otherID := v.Context.MachineID + "x"
			place(v.Context.Environment, otherID)
			if _, err := vault.Unwrap(v.Context.Environment, otherID, ck, pq); err == nil {
				t.Fatal("unwrap succeeded under a different machine id")
			}
			// sanity: the placed copies are byte-identical, so only the context differs
			if _, err := vault.Unwrap(v.Context.Environment, v.Context.MachineID, ck, pq); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestMachineCodeVectors checks testdata/vectors/machine-code: the machine
// code (hybrid.MachineCode, label nvolt/machine-fingerprint/v1) of every
// vector's keys. The file lives in a subdirectory so TestVectors' count of
// wrap vectors stays 13.
func TestMachineCodeVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "machine-code", "machine-codes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Schema string `json:"schema"`
		Label  string `json:"label"`
		Codes  []struct {
			Vector string `json:"vector"`
			Code   string `json:"code"`
		} `json:"codes"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Schema != "nvolt-machine-code/1" || f.Label != hybrid.MachineFingerprintLabel {
		t.Fatalf("schema %q label %q", f.Schema, f.Label)
	}
	if len(f.Codes) != 13 {
		t.Fatalf("want a code for each of the 13 vectors, have %d", len(f.Codes))
	}
	for _, c := range f.Codes {
		raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", c.Vector))
		if err != nil {
			t.Fatal(err)
		}
		var v vector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		der, err := base64.StdEncoding.DecodeString(v.Classical.PublicKeySPKI)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if v.PQ.EncapsulationKey == "" {
			got, err = hybrid.MachineCode(der, "", nil)
		} else {
			ek, derr := base64.StdEncoding.DecodeString(v.PQ.EncapsulationKey)
			if derr != nil {
				t.Fatal(derr)
			}
			got, err = hybrid.MachineCode(der, v.PQ.Alg, ek)
		}
		if err != nil || got != c.Code {
			t.Errorf("%s: code %q (%v), want %q", c.Vector, got, err, c.Code)
		}
	}
}

// TestMachineCodeV2Vectors checks testdata/vectors/machine-code/
// machine-codes-v2.json (review 25.4 A2): the v2 machine code
// (hybrid.MachineCodeV2, label nvolt/machine-fingerprint/v2) of every hybrid
// vector's keys with a test signing key derived from the listed seed.
func TestMachineCodeV2Vectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "machine-code", "machine-codes-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Schema string `json:"schema"`
		Label  string `json:"label"`
		Codes  []struct {
			Vector  string `json:"vector"`
			Seed    string `json:"signing_seed_hex"`
			FP      string `json:"signing_fp"`
			Ed25519 string `json:"signing_ed25519_b64"`
			MLDSA65 string `json:"signing_mldsa65_b64"`
			Code    string `json:"code"`
		} `json:"codes"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Schema != "nvolt-machine-code/2" || f.Label != hybrid.MachineFingerprintLabelV2 {
		t.Fatalf("schema %q label %q", f.Schema, f.Label)
	}
	if len(f.Codes) != 9 {
		t.Fatalf("want a code for each of the 9 hybrid vectors, have %d", len(f.Codes))
	}
	for _, c := range f.Codes {
		raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", c.Vector))
		if err != nil {
			t.Fatal(err)
		}
		var v vector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		der, _ := base64.StdEncoding.DecodeString(v.Classical.PublicKeySPKI)
		ek, _ := base64.StdEncoding.DecodeString(v.PQ.EncapsulationKey)
		seed, _ := hex.DecodeString(c.Seed)
		k, err := sign.NewKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		p := k.Public()
		if p.Fingerprint() != c.FP || base64.StdEncoding.EncodeToString(p.Ed25519) != c.Ed25519 || base64.StdEncoding.EncodeToString(p.MLDSA65) != c.MLDSA65 {
			t.Fatalf("%s: signing key does not derive from the seed", c.Vector)
		}
		got, err := hybrid.MachineCodeV2(der, v.PQ.Alg, ek, p.Ed25519, p.MLDSA65)
		if err != nil || got != c.Code {
			t.Errorf("%s: code %q (%v), want %q", c.Vector, got, err, c.Code)
		}
		v1, _ := hybrid.MachineCode(der, v.PQ.Alg, ek)
		if v1 == got {
			t.Errorf("%s: v2 code equals the v1 code", c.Vector)
		}
	}
}
