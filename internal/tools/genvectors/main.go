// Command genvectors writes the golden v2-wrap vectors in testdata/vectors.
// The vectors are the cross-platform contract (see testdata/vectors/README.md):
// they are produced once and committed, so it refuses to overwrite existing
// files unless -force is given.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
)

var b64 = base64.StdEncoding.EncodeToString

// testOnlyNote starts every description: the private keys in the vectors are
// published and must never protect anything.
const testOnlyNote = "TEST ONLY — private keys are public. "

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
	} `json:"pq,omitzero"` // absent in classical-only vectors
	Context struct {
		MachineID   string `json:"machine_id"`
		Project     string `json:"project"`
		Environment string `json:"environment"`
	} `json:"context"`
	WrapFile       *model.WrappedKeyV2 `json:"wrap_file"`
	ExpectedMaster string              `json:"expected_master_key"`
}

// spec is one vector: name prefix, machine key type and RSA size.
type spec struct {
	name, keyType string
	bits          int  // RSA only
	classical     bool // classical-v1 wrap (no ML-KEM part; EC/X25519 only)
}

func gen(sp spec, project, env string) (*vector, error) {
	keyType := sp.keyType
	v := &vector{Schema: "nvolt-vector/1", TestOnly: true}
	var der []byte
	switch keyType {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, sp.bits)
		if err != nil {
			return nil, err
		}
		v.Classical.PrivateKeyFormat = "pem-pkcs1"
		v.Classical.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
		if der, err = x509.MarshalPKIXPublicKey(&k.PublicKey); err != nil {
			return nil, err
		}
	case "p256":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		ek, err := k.ECDH()
		if err != nil {
			return nil, err
		}
		v.Classical.PrivateKeyFormat = "p256-scalar-b64"
		v.Classical.PrivateKey = b64(ek.Bytes())
		if der, err = x509.MarshalPKIXPublicKey(&k.PublicKey); err != nil {
			return nil, err
		}
	case "p384", "p521", "x25519":
		curve := map[string]ecdh.Curve{"p384": ecdh.P384(), "p521": ecdh.P521(), "x25519": ecdh.X25519()}[keyType]
		k, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		v.Classical.PrivateKeyFormat = keyType + "-scalar-b64"
		v.Classical.PrivateKey = b64(k.Bytes())
		if der, err = x509.MarshalPKIXPublicKey(k.PublicKey()); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown key type %q", keyType)
	}
	v.Classical.KeyType = keyType
	v.Classical.PublicKeySPKI = b64(der)

	var pqPub []byte
	if !sp.classical {
		seed, err := hybrid.GenerateMLKEMSeed()
		if err != nil {
			return nil, err
		}
		_, pqPub, err = hybrid.NewMLKEMKeyFromSeed(seed)
		if err != nil {
			return nil, err
		}
		v.PQ.Alg = model.AlgMLKEM
		v.PQ.SeedB64 = b64(seed)
		v.PQ.EncapsulationKey = b64(pqPub)
	}

	scope := "org"
	if project == "" {
		scope = "project"
	}
	v.Name = fmt.Sprintf("%s-%s", sp.name, env)
	desc := keyType
	if keyType == "rsa" {
		desc = fmt.Sprintf("rsa (%d-bit)", sp.bits)
	}
	wrapName := "hybrid-v1"
	if sp.classical {
		wrapName = "classical-v1 (no ML-KEM)"
	}
	v.Description = fmt.Sprintf(testOnlyNote+wrapName+" wrap, %s classical key, %s-vault context (project %q, environment %q)", desc, scope, project, env)
	v.Context.MachineID = "vector-" + sp.name
	v.Context.Project = project
	v.Context.Environment = env

	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		return nil, err
	}
	v.ExpectedMaster = b64(mk)
	ctx := hybrid.Context{MachineID: v.Context.MachineID, Project: project, Environment: env}
	if sp.classical {
		s, err := hybrid.WrapClassical(hybrid.Recipient{KeyType: keyType, ClassicalPub: der}, ctx, mk)
		if err != nil {
			return nil, err
		}
		v.WrapFile = &model.WrappedKeyV2{
			Version:    2,
			Scheme:     model.SchemeClassical,
			MachineID:  v.Context.MachineID,
			Classical:  model.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(s.ClassicalCT)},
			Nonce:      b64(s.Nonce),
			WrappedKey: b64(s.Ciphertext),
			GrantedBy:  "genvectors",
			GrantedAt:  time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
		}
		return v, nil
	}
	s, err := hybrid.Wrap(hybrid.Recipient{KeyType: keyType, ClassicalPub: der, PQPub: pqPub}, ctx, mk)
	if err != nil {
		return nil, err
	}
	v.WrapFile = &model.WrappedKeyV2{
		Version:    2,
		Scheme:     model.SchemeV2,
		MachineID:  v.Context.MachineID,
		Classical:  model.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(s.ClassicalCT)},
		PQ:         model.AlgCT{Alg: s.PQAlg, PublicKeyFingerprint: hybrid.Fingerprint(pqPub), CT: b64(s.PQCT)},
		Nonce:      b64(s.Nonce),
		WrappedKey: b64(s.Ciphertext),
		GrantedBy:  "genvectors",
		GrantedAt:  time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
	}
	return v, nil
}

func main() {
	out := flag.String("out", "testdata/vectors", "output directory")
	force := flag.Bool("force", false, "overwrite existing vector files (breaks every app that pinned them)")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatal(err)
	}
	type job struct {
		sp           spec
		project, env string
	}
	var jobs []job
	// rc1 set (4 files): rsa/p256 x org/project vault.
	for _, sp := range []spec{{"rsa", "rsa", 2048, false}, {"p256", "p256", 0, false}} {
		jobs = append(jobs, job{sp, "demo", "default"}, job{sp, "", "prod"})
	}
	// rc2 (item 20): one org-vault vector per added scheme / RSA size.
	for _, sp := range []spec{{"p384", "p384", 0, false}, {"p521", "p521", 0, false}, {"x25519", "x25519", 0, false},
		{"rsa3072", "rsa", 3072, false}, {"rsa4096", "rsa", 4096, false}} {
		jobs = append(jobs, job{sp, "demo", "default"})
	}
	// rc2 (item 20F): classical-only (classical-v1) wraps for the EC/X25519
	// schemes.
	for _, kt := range []string{"p256", "p384", "p521", "x25519"} {
		jobs = append(jobs, job{spec{kt + "-classical", kt, 0, true}, "demo", "default"})
	}
	for _, j := range jobs {
		{
			path := filepath.Join(*out, j.sp.name+"-"+j.env+".json")
			if _, err := os.Stat(path); err == nil && !*force {
				fmt.Println("kept", path, "(vectors are produced once; -force replaces)")
				continue
			}
			v, err := gen(j.sp, j.project, j.env)
			if err != nil {
				fatal(err)
			}
			b, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				fatal(err)
			}
			if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
				fatal(err)
			}
			fmt.Println("wrote", path)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "genvectors:", err)
	os.Exit(1)
}
