// Command iosfixture writes the host-side fixture for the iOS simulator test
// testSoftwareFakeJoinUnlockReveal (plan E Task 2, ruling R10). iOS test
// processes cannot run git, so the vault repo is made here:
//
//	<out>/owner/vault.git   bare repo: org vault with machine "laptop" (software
//	                        P-256 + ML-KEM, sealer "fake") owning demo/default
//	                        and one secret
//	<out>/appdata/          a pkg/mobile data directory with that repo
//	                        already added (repos.json + the clone, repo ID
//	                        owner_vault): the apps' on-device tests copy it
//	                        and open it with the real Go client
//	<out>/fixture.json      what the Swift test needs to play the laptop
//
// The apps' AddRepo accepts only https://github.com repos (rc2 decision), so
// the device tests cannot add the local file:// vault themselves: this host
// tool adds it here, with the host-only mobiletest.AllowLocalRepos (gomobile
// does not bind it, so the apps have no such switch).
//
// The "fake" sealer is the identity: its payload is the seed itself. The
// laptop's private key and seed are in fixture.json: TEST ONLY, the fixture
// protects nothing. <out> is removed and recreated on every run (the test
// pushes to the repo, so a fixture is single-use).
//
// <out> must be on the internal disk: simulator processes hang opening files
// on the SSD volume. `-target android` (rc2 item 27 G) drops that check: the
// Android build zips <out> into the instrumented tests' assets, and the test
// unpacks it on the emulator (repo_url is a host path: the test rewrites it
// in the copied app data to the unpacked bare repo). -zip writes that zip
// here (Gradle's own Zip task would drop the clone's .git: a default exclude).
package main

import (
	"archive/zip"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/iluxav/nvolt/internal/mobiletest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/mobile"
	"github.com/iluxav/nvolt/pkg/types"
)

// Fixture is fixture.json (read by mobile/ios/NvoltTests/HWFakesTests.swift).
type Fixture struct {
	TestOnly         bool   `json:"test_only"`
	RepoURL          string `json:"repo_url"`
	RepoID           string `json:"repo_id"`  // the repo's ID in app_data
	AppData          string `json:"app_data"` // pkg/mobile data dir with the repo added, relative to <out>
	LaptopMachineID  string `json:"laptop_machine_id"`
	LaptopP256Scalar string `json:"laptop_p256_scalar_b64"`     // raw 32-byte private scalar
	LaptopPublicDER  string `json:"laptop_p256_public_der_b64"` // SPKI DER (the Android test's Device.publicDer)
	LaptopSealedBlob string `json:"laptop_sealed_blob_b64"`     // framed "NVPQ1"|"fake"|seed
	SealerName       string `json:"sealer_name"`
	Project          string `json:"project"`
	Environment      string `json:"environment"`
	Key              string `json:"key"`
	Expected         string `json:"expected"`
}

const (
	laptopID    = "laptop"
	project     = "demo"
	environment = "default"
	secretKey   = "API_KEY"
	appDataDir  = "appdata"
)

// fakeSealer is the identity sealer the Swift FakeSealer mirrors.
type fakeSealer struct{}

func (fakeSealer) Name() string { return "fake" }
func (fakeSealer) Seal(seed []byte) ([]byte, error) {
	return append([]byte(nil), seed...), nil
}
func (fakeSealer) Unseal(p []byte) ([]byte, error) { return append([]byte(nil), p...), nil }

func main() {
	out := flag.String("out", "", "output directory (recreated; must be on the internal disk for ios)")
	target := flag.String("target", "ios", "ios (simulator reads <out> directly) or android (<out> is zipped into the test APK)")
	zipOut := flag.String("zip", "", "also write <out> as this zip file (android: the test APK asset)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "usage: iosfixture [-target ios|android] -out DIR")
		os.Exit(2)
	}
	if *target != "ios" && *target != "android" {
		fmt.Fprintln(os.Stderr, "iosfixture: -target must be ios or android")
		os.Exit(2)
	}
	if err := runFor(*out, *target == "ios"); err != nil {
		fmt.Fprintln(os.Stderr, "iosfixture:", err)
		os.Exit(1)
	}
	if *zipOut != "" {
		if err := zipDir(*out, *zipOut); err != nil {
			fmt.Fprintln(os.Stderr, "iosfixture:", err)
			os.Exit(1)
		}
	}
}

// zipDir writes every file under dir (dot-dirs such as .git included) to a
// new zip at dst, with slash-separated paths relative to dir.
func zipDir(dir, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			_, err := zw.Create(name + "/")
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("zip: %s is not a regular file", p)
		}
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(w, src)
		return err
	})
	if err := zw.Close(); err != nil && walkErr == nil {
		walkErr = err
	}
	if err := f.Close(); err != nil && walkErr == nil {
		walkErr = err
	}
	if walkErr != nil {
		os.Remove(dst)
	}
	return walkErr
}

// clearOut removes a previous fixture at out. It only deletes a directory
// that is empty or holds this tool's fixture.json, so a mistyped -out (say
// $HOME) is refused instead of wiped.
func clearOut(out string) error {
	entries, err := os.ReadDir(out)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if _, err := os.Stat(filepath.Join(out, "fixture.json")); err != nil {
			return fmt.Errorf("refusing to clear %s: not empty and holds no fixture.json", out)
		}
	}
	return os.RemoveAll(out)
}

func run(out string) error { return runFor(out, true) }

// runFor writes the fixture; forSimulator refuses /Volumes output dirs.
func runFor(out string, forSimulator bool) error {
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if forSimulator && strings.HasPrefix(out, "/Volumes/") {
		return errors.New("refusing an output dir under /Volumes: simulator processes hang on it")
	}
	if err := clearOut(out); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}

	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return err
	}
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		return err
	}
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return err
	}
	blob, err := seal.SealSeed(fakeSealer{}, seed)
	if err != nil {
		return err
	}
	m := &types.MachineInfo{
		ID: laptopID, Hostname: "laptop", Description: "Machine: laptop", KeyType: "p256",
		CreatedAt:   time.Now().UTC(),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek), Sealer: fakeSealer{}.Name()},
	}

	expected := "fixture-" + base64.RawURLEncoding.EncodeToString(randBytes(12))
	bare := filepath.Join(out, "owner", "vault.git")
	url := "file://" + bare
	if err := makeRepo(bare, filepath.Join(out, ".seed"), url, func(dir string) error {
		return seedVault(dir, m, expected)
	}); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(out, ".seed")); err != nil {
		return err
	}
	// The apps' device tests open this data dir instead of calling AddRepo
	// (which refuses file:// in the apps).
	mobiletest.AllowLocalRepos(true)
	repoID, err := mobile.NewClient(filepath.Join(out, appDataDir), "").AddRepo(url)
	if err != nil {
		return fmt.Errorf("seed app data: %w", err)
	}

	fx := Fixture{
		TestOnly:         true,
		RepoURL:          url,
		RepoID:           repoID,
		AppData:          appDataDir,
		LaptopMachineID:  laptopID,
		LaptopP256Scalar: base64.StdEncoding.EncodeToString(priv.Bytes()),
		LaptopPublicDER:  base64.StdEncoding.EncodeToString(der),
		LaptopSealedBlob: base64.StdEncoding.EncodeToString(blob),
		SealerName:       fakeSealer{}.Name(),
		Project:          project,
		Environment:      environment,
		Key:              secretKey,
		Expected:         expected,
	}
	b, err := json.MarshalIndent(&fx, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "fixture.json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// seedVault writes an org vault (project "demo") owned by m into dir: m is
// granted env "default", which holds secretKey=value.
func seedVault(dir string, m *types.MachineInfo, value string) error {
	v := vaultops.Vault{
		MachinesDir:    filepath.Join(dir, "machines"),
		WrappedKeysDir: filepath.Join(dir, project, "wrapped_keys"),
		SecretsDir:     filepath.Join(dir, project, "secrets"),
		Project:        project,
	}
	if err := v.AddMachine(m); err != nil {
		return err
	}
	mk := randBytes(32)
	defer clear(mk)
	if err := v.WrapFor(m, environment, mk, m.ID); err != nil {
		return err
	}
	es, err := vault.EncryptSecret(mk, value)
	if err != nil {
		return err
	}
	return vault.SaveEncryptedSecret(&vault.Paths{Secrets: v.SecretsDir}, environment, secretKey, es)
}

// makeRepo creates the bare repo at bare holding one commit of the files
// fill writes into the scratch worktree work.
func makeRepo(bare, work, url string, fill func(dir string) error) error {
	if _, err := git.PlainInit(bare, true); err != nil {
		return err
	}
	r, err := git.PlainInit(work, false)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("nvolt iOS test fixture vault (TEST ONLY)\n"), 0o644); err != nil {
		return err
	}
	if err := fill(work); err != nil {
		return err
	}
	wt, err := r.Worktree()
	if err != nil {
		return err
	}
	if err := wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		return err
	}
	sig := &object.Signature{Name: "iosfixture", Email: "iosfixture@localhost", When: time.Now()}
	if _, err := wt.Commit("seed fixture vault", &git.CommitOptions{Author: sig}); err != nil {
		return err
	}
	if _, err := r.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		return err
	}
	return r.Push(&git.PushOptions{RemoteName: "origin"})
}
