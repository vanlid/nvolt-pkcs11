// Command gensigvectors writes the signed-vault test vectors in
// testdata/vectors/signed (schema pqvolt-signed-vector/1, see the README
// there). Like genvectors it writes missing files only; -force overwrites,
// which breaks every implementation that pinned them. All kinds are
// deterministic except the signing-seed wraps (ML-KEM encapsulation and the
// classical half are randomized; those vectors are decrypt-only) and the
// small signed vault (random root key, wraps and nonces; check-only). The
// wraps and the vault reuse the published TEST-ONLY keys of
// testdata/vectors/p256-default.json and rsa-default.json.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	sv "github.com/iluxav/nvolt/pkg/core/sigvectors"
)

// deterministicKinds regenerate byte for byte.
var deterministicKinds = []string{sv.KindSign, sv.KindEnvKey, sv.KindVaultID, sv.KindCanon, sv.KindSignedFile}

type job struct {
	file, kind string
	build      func(in string) (any, error)
}

var jobs = []job{
	{"sign-derive.json", sv.KindSign, genSign},
	{"env-key.json", sv.KindEnvKey, genEnvKey},
	{"vault-id.json", sv.KindVaultID, genVaultID},
	{"canon.json", sv.KindCanon, genCanon},
	{"signed-file.json", sv.KindSignedFile, genSignedFile},
	{"signing-seed-wrap-p256.json", sv.KindSigningSeedWrap, func(in string) (any, error) {
		return genSeedWrap(in, "p256-default.json", "signing-seed-wrap-p256", seedFrom(0x40))
	}},
	{"signing-seed-wrap-rsa.json", sv.KindSigningSeedWrap, func(in string) (any, error) {
		return genSeedWrap(in, "rsa-default.json", "signing-seed-wrap-rsa", seedFrom(0x60))
	}},
	{"vault-small.json", sv.KindSignedVault, genSignedVault},
}

func header(name, kind, desc string) sv.Header {
	return sv.Header{Schema: sv.Schema, TestOnly: true, Name: name, Kind: kind, Description: sv.TestOnlyNote + " " + desc}
}

// seedFrom is the 32 bytes start, start+1, ...
func seedFrom(start byte) []byte {
	s := make([]byte, sign.SeedSize)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

func keyFrom(start byte) (*sign.PrivateKey, error) { return sign.NewKeyFromSeed(seedFrom(start)) }

var (
	memberSeedStart byte = 0x00 // sign-derive.json, signed-file.json member key
	rootSeedStart   byte = 0x20 // vault-id.json root key
	masterKey            = bytes.Repeat([]byte{0x01}, 32)
)

const (
	memberSigner = "vector-m1"
	filePath     = "demo/secrets/prod/API_TOKEN.enc.json"
)

func genSign(string) (any, error) {
	k, err := keyFrom(memberSeedStart)
	if err != nil {
		return nil, err
	}
	msg := []byte("TEST ONLY pqvolt hybrid signature vector")
	sig, err := k.Sign(msg)
	if err != nil {
		return nil, err
	}
	pub := k.Public()
	return &sv.SignVector{
		Header:           header("sign-derive", sv.KindSign, "Hybrid signing key from seed 00..1f (HKDF-SHA256 labels pqvolt/sign/ed25519/v1 and pqvolt/sign/ml-dsa-65/v1), its fingerprint, and a deterministic signature (Ed25519 + ML-DSA-65, context pqvolt/v1) over message_b64."),
		SeedB64:          seedFrom(memberSeedStart),
		Ed25519PublicB64: pub.Ed25519,
		MLDSA65PublicB64: pub.MLDSA65,
		Fingerprint:      pub.Fingerprint(),
		MessageB64:       msg,
		Signature:        sv.SigJSON{Ed25519: sig.Ed25519, MLDSA65: sig.MLDSA65},
	}, nil
}

func genEnvKey(string) (any, error) {
	seed, err := sign.EnvSeedFromMaster(masterKey)
	if err != nil {
		return nil, err
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	id, err := sign.MasterKeyID(masterKey)
	if err != nil {
		return nil, err
	}
	sk, err := sign.SecretKeyFromMaster(masterKey)
	if err != nil {
		return nil, err
	}
	return &sv.EnvKeyVector{
		Header:       header("env-key", sv.KindEnvKey, "Environment signing seed (HKDF-SHA256 label pqvolt/env-signing-seed/v1), its hybrid public key, the master-key ID (HMAC-SHA256 of pqvolt/master-key-id/v1, first 32 hex characters) and the secret encryption key (HKDF-SHA256 label pqvolt/secret-key/v1) of the master key 32 x 0x01."),
		MasterKeyB64: masterKey,
		EnvSeedB64:   seed,
		Public:       k.Public(),
		MasterKeyID:  id,
		SecretKeyB64: sk,
	}, nil
}

func genVaultID(string) (any, error) {
	k, err := keyFrom(rootSeedStart)
	if err != nil {
		return nil, err
	}
	id := sign.VaultID(k.Public())
	return &sv.VaultIDVector{
		Header:  header("vault-id", sv.KindVaultID, "Vault ID (pqv1- + lowercase unpadded base32 of SHA-256(pqvolt/vault-id/v1 || lp16(ed25519) || lp16(mldsa65))) and its short display form, for the root key of seed 20..3f."),
		Root:    k.Public(),
		VaultID: id,
		Short:   sign.ShortVaultID(id),
	}, nil
}

// canonAccept and canonReject mirror pkg/core/canon/canon_test.go.
var canonAccept = []sv.CanonCase{
	{In: `{"b":1, "a":{"d":[1,"x"],"c":null}}`, Out: `{"a":{"c":null,"d":[1,"x"]},"b":1}`},
	{In: " \n\t{ \"z\" : true , \"y\" : false }\n ", Out: `{"y":false,"z":true}`},
	{In: `[]`, Out: `[]`},
	{In: `{}`, Out: `{}`},
	{In: `"x"`, Out: `"x"`},
	{In: `0`, Out: `0`},
	{In: `-1`, Out: `-1`},
	{In: `9007199254740991`, Out: `9007199254740991`},
	{In: `-9007199254740991`, Out: `-9007199254740991`},
	{In: `{"B":1,"a":2,"A":3,"_":4,"aa":5,"":6}`, Out: `{"":6,"A":3,"B":1,"_":4,"a":2,"aa":5}`},
	{In: `[{"b":[],"a":{}},null]`, Out: `[{"a":{},"b":[]},null]`},
	{In: `"\u0007é/<>"`, Out: "\"\\u0007é/<>\""},
	{In: `"\/\u00e9\u001F\b\f\n\r\t\"\\\u007f&"`, Out: "\"/é\\u001f\\b\\f\\n\\r\\t\\\"\\\\\u007f&\""},
	{In: `"\ud83d\ude00"`, Out: "\"\U0001F600\""},
	{In: `"\u2028"`, Out: "\"\u2028\""},
}

var canonReject = []string{
	`{"a":1,"a":2}`, `{"x":{"a":1,"b":2,"a":3}}`, `1.5`, `1e3`, `1E3`, `[1.0]`, `-0`,
	`9007199254740992`, `9007199254740993`, `-9007199254740992`, `99999999999999999999999`,
	`"\ud800"`, `"\udc00x"`, `"\ud800\u0041"`, `{"é":1}`, `{"\u00e9":1}`,
	`{} {}`, `{}x`, `01`, `[01]`, ``, `{"a":}`, `[1,]`, `{"a" 1}`, `{1:2}`, `nul`, `NaN`, `+1`,
	"\"a\tb\"", "\"a\x00b\"", `[1 2]`, `{"a":1 "b":2}`, `[,1]`, `{,}`, `]`, `[}`, `1.`, `"\x"`, `"\u12"`, "\ufeff{}",
}

var canonRejectBytes = [][]byte{[]byte("\"\xff\""), []byte("{\"a\":\"\xc3\x28\"}")}

func genCanon(string) (any, error) {
	return &sv.CanonVector{
		Header:    header("canon", sv.KindCanon, "Canonical JSON (strict JCS subset): every accept.in must canonicalize to accept.out; every reject (and reject_b64, inputs that are not valid UTF-8) must be refused."),
		Accept:    canonAccept,
		Reject:    canonReject,
		RejectB64: canonRejectBytes,
	}, nil
}

// orderedFile writes a JSON object with members in the given order (the
// vector's file is deliberately not in canonical order).
func orderedFile(m map[string]json.RawMessage, order ...string) (json.RawMessage, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range order {
		raw, ok := m[k]
		if !ok {
			return nil, fmt.Errorf("member %q missing", k)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(raw)
	}
	if len(order) != len(m) {
		return nil, errors.New("member list incomplete")
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func genSignedFile(string) (any, error) {
	root, err := keyFrom(rootSeedStart)
	if err != nil {
		return nil, err
	}
	member, err := keyFrom(memberSeedStart)
	if err != nil {
		return nil, err
	}
	env, err := sign.EnvKeyFromMaster(masterKey)
	if err != nil {
		return nil, err
	}
	vid := sign.VaultID(root.Public())
	content := []byte(`{"version":3,"key":"API_TOKEN","value":"VEVTVCBPTkxZ","meta":{"z":1,"a":"é/<\u0007>"}}`)
	f, err := signedfile.Sign(content, signedfile.RoleMember, vid, filePath, memberSigner, member)
	if err != nil {
		return nil, err
	}
	if f, err = signedfile.Sign(f, signedfile.RoleEnv, vid, filePath, "", env); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(f, &m); err != nil {
		return nil, err
	}
	order := []string{"sig", "value", "meta", "key", "env_sig", "version"}
	file, err := orderedFile(m, order...)
	if err != nil {
		return nil, err
	}
	variant := func(change func(map[string]json.RawMessage) []string) (json.RawMessage, error) {
		c := map[string]json.RawMessage{}
		for k, v := range m {
			c[k] = v
		}
		return orderedFile(c, change(c)...)
	}
	var sig signedfile.Sig
	if err := json.Unmarshal(m["sig"], &sig); err != nil {
		return nil, err
	}
	sigWith := func(edit func(*signedfile.Sig)) json.RawMessage {
		s := sig
		edit(&s)
		raw, _ := json.Marshal(s)
		return raw
	}
	flip := func(s string) string {
		b, _ := base64.StdEncoding.DecodeString(s)
		b[len(b)/2] ^= 0x01
		return base64.StdEncoding.EncodeToString(b)
	}
	type neg struct {
		why    string
		vid    string
		path   string
		role   string
		change func(map[string]json.RawMessage) []string
	}
	negs := []neg{
		{why: "another vault ID", vid: sign.VaultID(member.Public())},
		{why: "another key name in the path", path: "demo/secrets/prod/OTHER.enc.json"},
		{why: "another environment in the path", path: "demo/secrets/staging/API_TOKEN.enc.json"},
		{why: "another project in the path", path: "other/secrets/prod/API_TOKEN.enc.json"},
		{why: "the member signature presented as the environment signature", role: signedfile.RoleEnv,
			change: func(c map[string]json.RawMessage) []string {
				c["env_sig"] = sigWith(func(s *signedfile.Sig) { s.Signer = "" })
				return order
			}},
		{why: "changed value", change: func(c map[string]json.RawMessage) []string {
			c["value"] = json.RawMessage(`"VEVTVCBPTkxa"`)
			return order
		}},
		{why: "added member", change: func(c map[string]json.RawMessage) []string {
			c["extra"] = json.RawMessage(`1`)
			return append(slices.Clone(order), "extra")
		}},
		{why: "removed member", change: func(c map[string]json.RawMessage) []string {
			delete(c, "meta")
			return []string{"sig", "value", "key", "env_sig", "version"}
		}},
		{why: "one bit of the ed25519 half flipped", change: func(c map[string]json.RawMessage) []string {
			c["sig"] = sigWith(func(s *signedfile.Sig) { s.Ed25519 = flip(s.Ed25519) })
			return order
		}},
		{why: "one bit of the ml-dsa-65 half flipped", change: func(c map[string]json.RawMessage) []string {
			c["sig"] = sigWith(func(s *signedfile.Sig) { s.MLDSA65 = flip(s.MLDSA65) })
			return order
		}},
		{why: "ml-dsa-65 half missing", change: func(c map[string]json.RawMessage) []string {
			c["sig"] = sigWith(func(s *signedfile.Sig) { s.MLDSA65 = "" })
			return order
		}},
		{why: "member signature missing", change: func(c map[string]json.RawMessage) []string {
			delete(c, "sig")
			return order[1:]
		}},
	}
	v := &sv.SignedFileVector{
		Header:  header("signed-file", sv.KindSignedFile, "A secret file signed by a member (role member, key of seed 00..1f, signer vector-m1) and by the environment key of env-key.json, in the vault of vault-id.json. file is deliberately not in canonical order. Its member signature must verify to signer; hash (content without signatures) and file_hash (whole canonical file) must match; every negative must fail."),
		VaultID: vid,
		Path:    filePath,
		Role:    signedfile.RoleMember,
		Public:  member.Public(),
		File:    file,
		Signer:  memberSigner,
	}
	if v.Hash, err = signedfile.Hash(file); err != nil {
		return nil, err
	}
	if v.FileHash, err = signedfile.FileHash(file); err != nil {
		return nil, err
	}
	for _, n := range negs {
		sn := sv.SignedFileNegative{Why: n.why, VaultID: n.vid, Path: n.path, Role: n.role}
		if n.change != nil {
			if sn.File, err = variant(n.change); err != nil {
				return nil, err
			}
		}
		v.Negatives = append(v.Negatives, sn)
	}
	return v, nil
}

// inputVector is the part of an nvolt-vector/1 file the seed wraps reuse.
type inputVector struct {
	Classical struct {
		KeyType          string `json:"key_type"`
		PrivateKeyFormat string `json:"private_key_format"`
		PrivateKey       string `json:"private_key"`
		PublicKeySPKI    []byte `json:"public_key_spki_b64"`
	} `json:"classical"`
	PQ struct {
		SeedB64          []byte `json:"seed_b64"`
		EncapsulationKey []byte `json:"encapsulation_key_b64"`
	} `json:"pq"`
	Context struct {
		MachineID string `json:"machine_id"`
	} `json:"context"`
}

func genSeedWrap(in, source, name string, seed []byte) (any, error) {
	raw, err := os.ReadFile(filepath.Join(in, source))
	if err != nil {
		return nil, err
	}
	var src inputVector
	if err := json.Unmarshal(raw, &src); err != nil {
		return nil, err
	}
	c := src.Classical
	r := hybrid.Recipient{KeyType: c.KeyType, ClassicalPub: c.PublicKeySPKI, PQPub: src.PQ.EncapsulationKey}
	s, err := hybrid.WrapSigningSeed(r, src.Context.MachineID, seed)
	if err != nil {
		return nil, err
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return &sv.SigningSeedWrapVector{
		Header: header(name, sv.KindSigningSeedWrap, fmt.Sprintf("Signing seed wrapped to the machine of testdata/vectors/%s (same TEST-ONLY keys) with the hybrid-v1 combiner under info prefix pqvolt/wrap/signing-seed/v1. Decrypt-only: it must open to expected_seed_b64 (whose hybrid public key is expected_public), and must not open for another machine ID or as a master-key wrap.", source)),
		Classical: sv.Classical{
			KeyType: c.KeyType, PrivateKeyFormat: c.PrivateKeyFormat, PrivateKey: c.PrivateKey, PublicKeySPKI: c.PublicKeySPKI,
		},
		PQ:        sv.PQ{SeedB64: src.PQ.SeedB64, EncapsulationKey: src.PQ.EncapsulationKey},
		MachineID: src.Context.MachineID,
		Wrapped: sv.WrappedSeed{
			Scheme:      sv.SchemeHybridV1,
			Classical:   sv.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(c.PublicKeySPKI), CT: s.ClassicalCT},
			PQ:          sv.AlgCT{Alg: s.PQAlg, PublicKeyFingerprint: hybrid.Fingerprint(src.PQ.EncapsulationKey), CT: s.PQCT},
			Nonce:       s.Nonce,
			WrappedSeed: s.Ciphertext,
		},
		ExpectedSeedB64: seed,
		ExpectedPublic:  k.Public(),
	}, nil
}

// generate writes the vectors of the given kinds (nil: all) to out and
// returns how many files it wrote. Existing files are kept unless force.
func generate(out, in string, force bool, kinds []string) (int, error) {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return 0, err
	}
	n := 0
	for _, j := range jobs {
		if kinds != nil && !slices.Contains(kinds, j.kind) {
			continue
		}
		path := filepath.Join(out, j.file)
		if _, err := os.Stat(path); err == nil && !force {
			fmt.Println("kept", path, "(vectors are produced once; -force replaces)")
			continue
		}
		v, err := j.build(in)
		if err != nil {
			return n, fmt.Errorf("%s: %w", j.file, err)
		}
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return n, err
		}
		b = append(b, '\n')
		if err := sv.Check(b); err != nil {
			return n, fmt.Errorf("%s: generated vector fails its own check: %w", j.file, err)
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return n, err
		}
		fmt.Println("wrote", path)
		n++
	}
	return n, nil
}

func main() {
	out := flag.String("out", "testdata/vectors/signed", "output directory")
	in := flag.String("in", "testdata/vectors", "directory of the nvolt-vector/1 files whose keys the seed wraps reuse")
	force := flag.Bool("force", false, "overwrite existing vector files (breaks every implementation that pinned them)")
	flag.Parse()
	if _, err := generate(*out, *in, *force, nil); err != nil {
		fmt.Fprintln(os.Stderr, "gensigvectors:", err)
		os.Exit(1)
	}
}
