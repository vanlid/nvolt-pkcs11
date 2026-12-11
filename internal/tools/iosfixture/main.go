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
//	<out>/owner/rewrite.git bare repo: the same vault, whose history was
//	                        rewritten (force push) after <out>/appdata-rewrite
//	                        pulled it: that clone's first Sync refuses
//	                        ("history rewritten"), the S0 Review rewrite UI tests
//	<out>/appdata-rewrite/  a pkg/mobile data directory with rewrite.git added
//	<out>/owner/signed.git  bare repo: a SIGNED org vault (1.0.25.4) created by
//	                        "laptop" (genesis, member with a signing key wrapped
//	                        to its software keys), demo/default with one secret
//	                        and a second machine "joiner" that joined but is
//	                        not a member yet (its signed machine file only):
//	                        granting it vouches, with its machine code
//	                        (review 25.4: v2, covering its signing key)
//	<out>/appdata-signed/   a pkg/mobile data directory with signed.git added
//	                        but its vault ID NOT pinned: the app shows the
//	                        trust sheet first (S5 real-core UI tests)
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
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/iluxav/nvolt/internal/mobiletest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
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
	// The rewritten-history vault (S0): its repo URL, ID and app data, the
	// branch, and the commit Review rewrite lists as dropped ("<7 hex> <subject>").
	RewriteRepoURL string `json:"rewrite_repo_url"`
	RewriteRepoID  string `json:"rewrite_repo_id"`
	RewriteAppData string `json:"rewrite_app_data"`
	RewriteBranch  string `json:"rewrite_branch"`
	RewriteDropped string `json:"rewrite_dropped"`
	// The signed vault (25.4): its repo URL, ID and app data (not pinned),
	// its vault ID and the 20-character short form the trust sheet shows.
	SignedRepoURL string `json:"signed_repo_url"`
	SignedRepoID  string `json:"signed_repo_id"`
	SignedAppData string `json:"signed_app_data"`
	SignedVaultID string `json:"signed_vault_id"`
	SignedShort   string `json:"signed_short"`
	// A machine of the signed vault that joined but is not a member yet
	// (review 25.4): the first grant vouches for it and needs this code,
	// its v2 machine code, which the apps' vouch dialog shows.
	SignedJoinerID   string `json:"signed_joiner_id"`
	SignedJoinerCode string `json:"signed_joiner_code"`
}

const (
	laptopID    = "laptop"
	joinerID    = "joiner"
	project     = "demo"
	environment = "default"
	secretKey   = "API_KEY"
	appDataDir  = "appdata"
	// rewriteAppDataDir holds the clone of rewrite.git made before its rewrite.
	rewriteAppDataDir = "appdata-rewrite"
	// signedAppDataDir holds the clone of signed.git (vault ID not pinned).
	signedAppDataDir = "appdata-signed"
	// droppedSubject is the commit the rewrite removes from the remote.
	droppedSubject = "fixture: the commit the rewrite drops"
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
	rwBare := filepath.Join(out, "owner", "rewrite.git")
	rwURL := "file://" + rwBare
	rw, err := makeRewrittenRepo(rwBare, filepath.Join(out, ".seed-rewrite"), rwURL,
		filepath.Join(out, rewriteAppDataDir), func(dir string) error { return seedVault(dir, m, expected) })
	if err != nil {
		return fmt.Errorf("rewritten vault: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(out, ".seed-rewrite")); err != nil {
		return err
	}
	signedBare := filepath.Join(out, "owner", "signed.git")
	signedURL := "file://" + signedBare
	var vaultID, joinerCode string
	if err := makeRepo(signedBare, filepath.Join(out, ".seed-signed"), signedURL, func(dir string) error {
		var err error
		if vaultID, err = seedSignedVault(dir, m, expected); err != nil {
			return err
		}
		joinerCode, err = addJoiner(dir, vaultID)
		return err
	}); err != nil {
		return fmt.Errorf("signed vault: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(out, ".seed-signed")); err != nil {
		return err
	}
	// AddRepo, not AddRepoWithVault: nothing is pinned, the app asks.
	signedID, err := mobile.NewClient(filepath.Join(out, signedAppDataDir), "").AddRepo(signedURL)
	if err != nil {
		return fmt.Errorf("seed signed app data: %w", err)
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
		RewriteRepoURL:   rwURL,
		RewriteRepoID:    rw.repoID,
		RewriteAppData:   rewriteAppDataDir,
		RewriteBranch:    rw.branch,
		RewriteDropped:   rw.dropped,
		SignedRepoURL:    signedURL,
		SignedRepoID:     signedID,
		SignedAppData:    signedAppDataDir,
		SignedVaultID:    vaultID,
		SignedShort:      sign.ShortVaultID(vaultID),
		SignedJoinerID:   joinerID,
		SignedJoinerCode: joinerCode,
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

// seedSignedVault writes a signed org vault (project "demo") into dir, as
// `pqvolt init` does on a 1.0.25.4 laptop: m (a copy) gets a signing key
// wrapped to its own classical and ML-KEM keys, the genesis makes it the
// first member, then env "default" gets a key (m's wrap) and
// secretKey=value, all signed. It returns the vault ID.
func seedSignedVault(dir string, laptop *types.MachineInfo, value string) (string, error) {
	m := *laptop
	seed, err := sign.GenerateSeed()
	if err != nil {
		return "", err
	}
	defer clear(seed)
	if m.Signing, err = members.NewSigningInfo(&m, seed); err != nil {
		return "", err
	}
	key, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return "", err
	}
	defer key.Wipe()
	v := vaultops.Vault{
		MachinesDir:    filepath.Join(dir, "machines"),
		WrappedKeysDir: filepath.Join(dir, project, "wrapped_keys"),
		SecretsDir:     filepath.Join(dir, project, "secrets"),
		Project:        project,
	}
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		return "", err
	}
	by := vaultops.Signer{MachineID: m.ID, Key: key}
	id, ch, err := vaultops.InitSigned(v, members.LayoutOrg, &m, by)
	if err != nil {
		return "", err
	}
	if err := vaultops.Apply(ch); err != nil {
		return "", err
	}
	tr := trust.New("iosfixture")
	if err := tr.Pin(id); err != nil {
		return "", err
	}
	open := func() (*vaultops.Signed, error) { return vaultops.OpenSigned(v, tr) }
	mk := randBytes(32)
	defer clear(mk)
	sv, err := open()
	if err != nil {
		return "", err
	}
	ws, err := sv.CreateEnv(environment, mk, by, nil)
	if err != nil {
		return "", err
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		return "", err
	}
	if sv, err = open(); err != nil {
		return "", err
	}
	w, err := sv.PutSecret(environment, secretKey, value, mk, by)
	if err != nil {
		return "", err
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: []vaultops.SignedWrite{w}}); err != nil {
		return "", err
	}
	return id, nil
}

// addJoiner writes the signed machine file of joinerID into the signed vault
// at dir, as Join does on a new device (software P-256 + ML-KEM keys, a new
// signing key; not a member: nobody vouched yet). It returns the machine's
// v2 code (review 25.4), the code its device would show.
func addJoiner(dir, vaultID string) (string, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return "", err
	}
	kseed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		return "", err
	}
	defer clear(kseed)
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(kseed)
	if err != nil {
		return "", err
	}
	m := &types.MachineInfo{
		ID: joinerID, Hostname: "joiner", Description: "Machine: joiner", KeyType: "p256",
		CreatedAt:   time.Now().UTC(),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek), Sealer: fakeSealer{}.Name()},
	}
	seed, err := sign.GenerateSeed()
	if err != nil {
		return "", err
	}
	defer clear(seed)
	if m.Signing, err = members.NewSigningInfo(m, seed); err != nil {
		return "", err
	}
	key, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return "", err
	}
	defer key.Wipe()
	if err := vault.PublishMachineSigned(&vault.Paths{Machines: filepath.Join(dir, "machines")}, m, key, vaultID); err != nil {
		return "", err
	}
	return vaultops.ApprovalCode(m, true)
}

type rewrittenRepo struct{ repoID, branch, dropped string }

// makeRewrittenRepo makes a vault whose remote history is rewritten after a
// clone pulled it: commit A (the vault, by makeRepo), commit B on top, pushed;
// dataDir adds the repo (its clone has B); then the remote is force-pushed to
// A + C. The clone's next Sync refuses (history rewritten) and RewriteStatus
// lists B as dropped. The vault files stay as in A, so the laptop still opens
// it after Accept rewritten history.
func makeRewrittenRepo(bare, work, url, dataDir string, fill func(dir string) error) (rewrittenRepo, error) {
	var rw rewrittenRepo
	if err := makeRepo(bare, work, url, fill); err != nil {
		return rw, err
	}
	r, err := git.PlainOpen(work)
	if err != nil {
		return rw, err
	}
	wt, err := r.Worktree()
	if err != nil {
		return rw, err
	}
	base, err := r.Head()
	if err != nil {
		return rw, err
	}
	commit := func(file, msg string) (plumbing.Hash, error) {
		if err := os.WriteFile(filepath.Join(work, file), []byte(msg+"\n"), 0o644); err != nil {
			return plumbing.ZeroHash, err
		}
		if _, err := wt.Add(file); err != nil {
			return plumbing.ZeroHash, err
		}
		sig := &object.Signature{Name: "iosfixture", Email: "iosfixture@localhost", When: time.Now()}
		return wt.Commit(msg, &git.CommitOptions{Author: sig})
	}
	dropped, err := commit("NOTES.md", droppedSubject)
	if err != nil {
		return rw, err
	}
	if err := r.Push(&git.PushOptions{RemoteName: "origin"}); err != nil {
		return rw, err
	}
	if rw.repoID, err = mobile.NewClient(dataDir, "").AddRepo(url); err != nil {
		return rw, fmt.Errorf("add before the rewrite: %w", err)
	}
	if err := wt.Reset(&git.ResetOptions{Commit: base.Hash(), Mode: git.HardReset}); err != nil {
		return rw, err
	}
	if _, err := commit("REWRITE.md", "fixture: rewritten history"); err != nil {
		return rw, err
	}
	if err := r.Push(&git.PushOptions{RemoteName: "origin", Force: true}); err != nil {
		return rw, fmt.Errorf("force push: %w", err)
	}
	rw.branch = base.Name().Short()
	rw.dropped = dropped.String()[:7] + " " + droppedSubject
	return rw, nil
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
