package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	sv "github.com/iluxav/nvolt/pkg/core/sigvectors"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// vaultMachine is a TEST-ONLY machine of an nvolt-vector/1 input file with a
// signing key from a fixed seed.
type vaultMachine struct {
	src  inputVector
	info *types.MachineInfo
	key  *sign.PrivateKey
}

func loadVaultMachine(in, source string, seed []byte) (*vaultMachine, error) {
	raw, err := os.ReadFile(filepath.Join(in, source))
	if err != nil {
		return nil, err
	}
	var src inputVector
	if err := json.Unmarshal(raw, &src); err != nil {
		return nil, err
	}
	kt := src.Classical.KeyType
	if kt == "rsa" {
		kt = ""
	}
	m := &types.MachineInfo{
		ID:          src.Context.MachineID,
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: src.Classical.PublicKeySPKI})),
		Fingerprint: hybrid.Fingerprint(src.Classical.PublicKeySPKI),
		Hostname:    src.Context.MachineID,
		Description: "TEST ONLY vector machine",
		CreatedAt:   time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		KeyType:     kt,
		PQ: &types.PQInfo{Alg: "ml-kem-768", PublicKey: base64.StdEncoding.EncodeToString(src.PQ.EncapsulationKey),
			Fingerprint: hybrid.Fingerprint(src.PQ.EncapsulationKey), Sealer: "software"},
	}
	if m.Signing, err = members.NewSigningInfo(m, seed); err != nil {
		return nil, err
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return &vaultMachine{src: src, info: m, key: k}, nil
}

func (m *vaultMachine) signer() vaultops.Signer {
	return vaultops.Signer{MachineID: m.info.ID, Key: m.key}
}

// genSignedVault builds a small signed project vault with the vaultops
// writers: A (p256-default) creates it, vouches B (rsa-default), creates
// environment prod for both and writes two secrets.
func genSignedVault(in string) (any, error) {
	a, err := loadVaultMachine(in, "p256-default.json", seedFrom(0x40))
	if err != nil {
		return nil, err
	}
	b, err := loadVaultMachine(in, "rsa-default.json", seedFrom(0x60))
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "gensigvectors-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	root := filepath.Join(tmp, ".nvolt")
	v := vaultops.Vault{MachinesDir: filepath.Join(root, "machines"), WrappedKeysDir: filepath.Join(root, "wrapped_keys"), SecretsDir: filepath.Join(root, "secrets")}
	id, ch, err := vaultops.InitSigned(v, members.LayoutProject, a.info, a.signer())
	if err != nil {
		return nil, err
	}
	if err := vaultops.Apply(ch); err != nil {
		return nil, err
	}
	raw, err := members.MarshalMachine(b.info)
	if err != nil {
		return nil, err
	}
	bfile, err := members.SignMachineFile(raw, b.info.ID, b.key, id)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(v.MachinesDir, b.info.ID+".json"), bfile, 0o644); err != nil {
		return nil, err
	}
	tr := trust.New("generator")
	if err := tr.Pin(id); err != nil {
		return nil, err
	}
	open := func() (*vaultops.Signed, error) { return vaultops.OpenSigned(v, tr) }
	step := func(ws ...vaultops.SignedWrite) error { return vaultops.Apply(vaultops.Changes{Writes: ws}) }
	s, err := open()
	if err != nil {
		return nil, err
	}
	// The generator vouches for its own test machine: its code is the one
	// the device would show.
	code, err := vaultops.MachineCodeV2(b.info)
	if err != nil {
		return nil, err
	}
	w, err := s.PrepareVouch(b.info.ID, a.signer(), code)
	if err != nil {
		return nil, err
	}
	if err := step(w); err != nil {
		return nil, err
	}
	mk := bytes.Repeat([]byte{0x02}, 32)
	if s, err = open(); err != nil {
		return nil, err
	}
	ws, err := s.CreateEnv("prod", mk, a.signer(), []string{b.info.ID})
	if err != nil {
		return nil, err
	}
	if err := step(ws...); err != nil {
		return nil, err
	}
	for _, kv := range [][2]string{{"API_KEY", "TEST ONLY value 1"}, {"DB_URL", "TEST ONLY value 2"}} {
		if s, err = open(); err != nil {
			return nil, err
		}
		w, err := s.PutSecret("prod", kv[0], kv[1], mk, a.signer())
		if err != nil {
			return nil, err
		}
		if err := step(w); err != nil {
			return nil, err
		}
	}
	files := map[string]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		c, err := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = string(c)
		return err
	})
	if err != nil {
		return nil, err
	}
	other, err := keyFrom(rootSeedStart)
	if err != nil {
		return nil, err
	}
	otherID := sign.VaultID(other.Public())
	if otherID == id {
		return nil, errors.New("vault IDs collide")
	}
	c := a.src.Classical
	return &sv.SignedVaultVector{
		Header:        header("vault-small", sv.KindSignedVault, "A small signed project vault (content root .nvolt/): machine vector-p256 (keys of testdata/vectors/p256-default.json, signing seed 40..5f) created it (genesis, throwaway root key), vouched vector-rsa (rsa-default.json, signing seed 60..7f), created environment prod (master key 32 x 0x02) for both and wrote two secrets. Check-only (random root key, wraps and nonces): write files to <tmp>/.nvolt, pin pinned_vault_id, every file must verify, the members must have the expected status, the machine's wrap must open and reveal expect.secret. Every negative must fail."),
		Layout:        members.LayoutProject,
		Files:         files,
		PinnedVaultID: id,
		Machine: sv.VaultMachine{ID: a.info.ID,
			Classical: sv.Classical{KeyType: c.KeyType, PrivateKeyFormat: c.PrivateKeyFormat, PrivateKey: c.PrivateKey, PublicKeySPKI: c.PublicKeySPKI},
			PQ:        sv.PQ{SeedB64: a.src.PQ.SeedB64, EncapsulationKey: a.src.PQ.EncapsulationKey}},
		Expect: sv.VaultExpect{
			Members: []sv.ExpectMember{{MachineID: a.info.ID, Status: "member"}, {MachineID: b.info.ID, Status: "member"}},
			Secret:  sv.ExpectSecret{Env: "prod", Key: "API_KEY", Value: "TEST ONLY value 1"},
		},
		Negatives: []sv.VaultNegative{
			{Why: "two secret files swapped", Swap: []string{"secrets/prod/API_KEY.enc.json", "secrets/prod/DB_URL.enc.json"}},
			{Why: "environment signature dropped", DeleteMember: &sv.DeleteMember{Path: "secrets/prod/API_KEY.enc.json", Member: "env_sig"}},
			{Why: "vector-rsa's public_key replaced", SetString: &sv.SetString{Path: "machines/" + b.info.ID + ".json", Field: "public_key", Value: a.info.PublicKey}},
			{Why: "another pinned vault ID", PinnedVaultID: otherID},
		},
	}, nil
}
