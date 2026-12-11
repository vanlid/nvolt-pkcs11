package mobile

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/atomicfile"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytags"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// Repo kinds reported by ListRepos.
const (
	kindOrg     = "org"     // machines/ at the root, one dir per project
	kindProject = "project" // .nvolt/ at the root: content in .nvolt/.nvolt/ (CLI) or .nvolt/ (see projectRoot)
)

const reposFile = "repos.json"

type repoEntry struct {
	ID   string `json:"id"`
	URL  string `json:"url"`
	Kind string `json:"kind"`
	// VaultID is the signed vault ID the QR link named when the repo was
	// added (AddRepoWithVault); "" otherwise. The pin itself lives in the
	// trust store.
	VaultID string `json:"vault_id,omitempty"`
	// SignedAtAdd records that the clone was already a signed vault when it
	// was added (VaultStatus "switched" is the opposite: added unsigned,
	// signed now).
	SignedAtAdd bool `json:"signed_at_add,omitempty"`
}

// repoJSON is one ListRepos entry.
type repoJSON struct {
	ID   string `json:"id"`
	URL  string `json:"url"`
	Kind string `json:"kind"`
}

func (c *Client) reposDir() string { return filepath.Join(c.dataDir, "repos") }

func (c *Client) repoDir(id string) string { return filepath.Join(c.reposDir(), id) }

func (c *Client) loadRepos() ([]repoEntry, error) {
	b, err := os.ReadFile(filepath.Join(c.dataDir, reposFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []repoEntry
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, fmt.Errorf("corrupt %s: %w", reposFile, err)
	}
	return rs, nil
}

func (c *Client) saveRepos(rs []repoEntry) error {
	b, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.dataDir, reposFile), b, 0o600)
}

func (c *Client) findRepo(id string) (*repoEntry, error) {
	rs, err := c.loadRepos()
	if err != nil {
		return nil, err
	}
	for i := range rs {
		if rs[i].ID == id {
			return &rs[i], nil
		}
	}
	return nil, fmt.Errorf("unknown repo %q", id)
}

var idUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// repoIDFromURL derives "<owner>_<repo>" from the last two path elements of
// the URL (".git" stripped).
func repoIDFromURL(raw string) (string, error) {
	p := raw
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		p = u.Path
	}
	p = strings.TrimSuffix(strings.TrimRight(p, "/"), ".git")
	parts := strings.Split(strings.Trim(filepath.ToSlash(p), "/"), "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return "", fmt.Errorf("cannot derive a repo name from %q", raw)
	}
	name := parts[len(parts)-1]
	if len(parts) >= 2 {
		name = parts[len(parts)-2] + "_" + name
	}
	id := strings.Trim(idUnsafe.ReplaceAllString(name, "-"), ".-")
	if id == "" {
		return "", fmt.Errorf("cannot derive a repo name from %q", raw)
	}
	return id, nil
}

// sameURL compares repo URLs ignoring a trailing "/" or ".git" and case.
func sameURL(a, b string) bool {
	n := func(s string) string {
		return strings.TrimSuffix(strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), "/"), ".git")
	}
	return n(a) == n(b)
}

// projectRoot is the directory holding machines/, secrets/ and wrapped_keys/
// of the project vault cloned at dir. The CLI (like upstream nvolt) writes a
// project vault to <repo>/.nvolt/.nvolt/: GetLocalVaultPath is <cwd>/.nvolt
// and GetVaultPaths adds .nvolt again in local mode. That layout is used
// whenever <repo>/.nvolt/.nvolt is a directory. Otherwise the content sits
// directly in <repo>/.nvolt/ (what the apps read before 25.3, e.g.
// vanlid/github-runners, written by the CLI through a vault-cwd symlink) and is
// read and written there, in place. Nothing is ever moved between the two.
func projectRoot(dir string) string {
	nv := filepath.Join(dir, vault.NvoltDir)
	if nested := filepath.Join(nv, vault.NvoltDir); isDir(nested) {
		return nested
	}
	return nv
}

// detectKind: a .nvolt/ dir at the root is a project vault; anything else
// (machines/ at the root, or a repo with no vault yet) is an org vault.
func detectKind(dir string) string {
	if fi, err := os.Stat(filepath.Join(dir, vault.NvoltDir)); err == nil && fi.IsDir() {
		return kindProject
	}
	return kindOrg
}

// AddRepo clones url into app storage and registers it. GitHub repos
// (https://github.com/<owner>/<repo> or <owner>/<repo>) and https repos on
// other git hosts are accepted (see parseRepoURL); the URL is stored
// canonical. The ID is "<owner>_<repo>" for GitHub and
// "<host>_<owner>_<repo>" for other hosts (no clash with a GitHub repo of the
// same name). Credentials: see Client.auth (a host's own token only). The
// vault kind (org or project) is detected from the clone. Adding an already
// registered URL returns its existing ID.
func (c *Client) AddRepo(url string) (string, error) {
	return c.addRepo(url, "")
}

// addRepo is AddRepo; a non-empty vaultID (checked by AddRepoWithVault) must
// be the clone's signed vault ID and is pinned.
func (c *Client) addRepo(url, vaultID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	url = strings.TrimSpace(url)
	if url == "" {
		return "", errors.New("empty repo URL")
	}
	url, err := checkRepoURL(url)
	if err != nil {
		return "", err
	}
	rs, err := c.loadRepos()
	if err != nil {
		return "", err
	}
	id, err := repoIDFromURL(url)
	if err != nil {
		return "", err
	}
	if h := urlHost(url); h != "" && h != githubHost {
		id = idUnsafe.ReplaceAllString(h, "-") + "_" + id
	}
	for i, r := range rs {
		if sameURL(r.URL, url) {
			if vaultID != "" {
				if err := c.pinFromQR(&rs[i], vaultID); err != nil {
					return "", err
				}
				if rs[i].VaultID == "" {
					rs[i].VaultID = vaultID
					if err := c.saveRepos(rs); err != nil {
						return "", err
					}
				}
			}
			return r.ID, nil
		}
		if r.ID == id {
			return "", fmt.Errorf("repo id %q already used by %s", id, r.URL)
		}
	}
	dir := c.repoDir(id)
	if err := os.RemoveAll(dir); err != nil { // leftover of a failed clone
		return "", err
	}
	if err := os.MkdirAll(c.reposDir(), 0o700); err != nil {
		return "", err
	}
	if err := c.clone(url, dir); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	e := repoEntry{ID: id, URL: url, Kind: detectKind(dir), VaultID: vaultID}
	if v, _, err := c.vaultForEntry(&e, ""); err == nil {
		e.SignedAtAdd = vaultops.IsSigned(v)
	}
	if vaultID != "" {
		if err := c.pinFromQR(&e, vaultID); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	rs = append(rs, e)
	if err := c.saveRepos(rs); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return id, nil
}

// ListRepos returns JSON [{"id","url","kind"}]; kind is "org" or "project",
// re-detected from the clone.
func (c *Client) ListRepos() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rs, err := c.loadRepos()
	if err != nil {
		return "", err
	}
	out := []repoJSON{}
	for _, r := range rs {
		out = append(out, repoJSON{ID: r.ID, URL: r.URL, Kind: detectKind(c.repoDir(r.ID))})
	}
	return jsonString(out)
}

// RemoveRepo forgets repoID on this device: its unlocked keys, its trust
// store (both layouts and older location spellings: adding the repo again is
// a first contact that asks for the vault ID again), its signing-seed copies,
// the clone and the repos.json entry, in that order (the entry goes last, so
// a failure halfway can be retried). Nothing is pushed: this device's
// machine record stays in the vault (`pqvolt machine rm` on a computer). The
// app removes this device's identity for the repo (Keychain/Keystore keys,
// sealed blob) itself. Links in the clone are removed, never followed.
func (c *Client) RemoveRepo(repoID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	c.dropRepoKeys(r.ID)
	dir := c.repoDir(r.ID)
	for _, k := range []string{kindOrg, kindProject} {
		sub := ""
		if k == kindProject {
			sub = vault.NvoltDir
		}
		locs := append([]string{c.trustLocationFor(r, k)}, trust.LegacyLocationKeys(r.URL, sub, dir)...)
		for _, loc := range locs {
			if err := os.Remove(c.trustPath(loc)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove repo %s: %w", r.ID, err)
			}
		}
	}
	if err := os.RemoveAll(filepath.Join(c.dataDir, sigDirName, r.ID)); err != nil {
		return fmt.Errorf("remove repo %s: %w", r.ID, err)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove repo %s: %w", r.ID, err)
	}
	rs, err := c.loadRepos()
	if err != nil {
		return err
	}
	kept := rs[:0]
	for _, e := range rs {
		if e.ID != r.ID {
			kept = append(kept, e)
		}
	}
	return c.saveRepos(kept)
}

func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// checkName refuses names that could escape their directory.
func checkName(what, s string) error {
	if s == "" || strings.ContainsAny(s, "/\\\x00") || strings.HasPrefix(s, ".") {
		return fmt.Errorf("invalid %s %q", what, s)
	}
	return nil
}

var keyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// vaultFor resolves the vault view of project in repo. Project vaults only
// have project ""; org vaults need a project dir name.
func (c *Client) vaultFor(repoID, project string) (vaultops.Vault, string, error) {
	r, err := c.findRepo(repoID)
	if err != nil {
		return vaultops.Vault{}, "", err
	}
	return c.vaultForEntry(r, project)
}

// vaultForEntry is vaultFor for a repo entry (registered or being added).
func (c *Client) vaultForEntry(r *repoEntry, project string) (vaultops.Vault, string, error) {
	dir := c.repoDir(r.ID)
	if err := checkVaultArea(dir); err != nil {
		return vaultops.Vault{}, "", err
	}
	if err := c.checkKind(r); err != nil {
		return vaultops.Vault{}, "", err
	}
	if detectKind(dir) == kindProject {
		if project != "" {
			return vaultops.Vault{}, "", fmt.Errorf("project vault %s has no project %q (use \"\")", r.ID, project)
		}
		root := projectRoot(dir)
		return vaultops.Vault{
			MachinesDir:    filepath.Join(root, vault.MachinesDir),
			WrappedKeysDir: filepath.Join(root, vault.WrappedKeysDir),
			SecretsDir:     filepath.Join(root, vault.SecretsDir),
		}, dir, nil
	}
	if project != "" {
		if err := checkName("project", project); err != nil {
			return vaultops.Vault{}, "", err
		}
		if project == vault.MachinesDir {
			return vaultops.Vault{}, "", fmt.Errorf("invalid project %q", project)
		}
	}
	return vaultops.Vault{
		MachinesDir:    filepath.Join(dir, vault.MachinesDir),
		WrappedKeysDir: filepath.Join(dir, project, vault.WrappedKeysDir),
		SecretsDir:     filepath.Join(dir, project, vault.SecretsDir),
		Project:        project,
	}, dir, nil
}

// envVault is vaultFor for an operation on one environment of a project.
func (c *Client) envVault(repoID, project, environment string) (vaultops.Vault, string, error) {
	if err := checkName("environment", environment); err != nil {
		return vaultops.Vault{}, "", err
	}
	v, dir, err := c.vaultFor(repoID, project)
	if err != nil {
		return v, dir, err
	}
	if v.Project == "" && detectKind(dir) == kindOrg {
		return v, dir, errors.New("org vault: a project is required")
	}
	return v, dir, nil
}

func subdirs(dir string) ([]string, error) {
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// ListProjects returns a JSON array of project names: [""] for a project
// vault; for an org vault every root dir holding secrets/ or wrapped_keys/.
func (c *Client) ListProjects(repoID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return "", err
	}
	if err := c.checkSigned(r.ID, ""); err != nil {
		return "", err
	}
	dir := c.repoDir(r.ID)
	if detectKind(dir) == kindProject {
		return `[""]`, nil
	}
	out, err := orgProjects(dir)
	if err != nil {
		return "", err
	}
	return jsonString(out)
}

// ListEnvs returns a JSON array of the environments of project (dirs under
// wrapped_keys/ or secrets/).
func (c *Client) ListEnvs(repoID, project string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, _, err := c.vaultFor(repoID, project)
	if err != nil {
		return "", err
	}
	if err := c.checkSigned(repoID, project); err != nil {
		return "", err
	}
	set := map[string]bool{}
	for _, d := range []string{v.WrappedKeysDir, v.SecretsDir} {
		ds, err := subdirs(d)
		if err != nil {
			return "", err
		}
		for _, e := range ds {
			set[e] = true
		}
	}
	out := []string{}
	for e := range set {
		out = append(out, e)
	}
	sort.Strings(out)
	return jsonString(out)
}

const secretSuffix = ".enc.json"

// ListKeys returns a JSON array of the secret names (never values) in env.
func (c *Client) ListKeys(repoID, project, environment string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	if err := c.checkSigned(repoID, project); err != nil {
		return "", err
	}
	es, err := os.ReadDir(filepath.Join(v.SecretsDir, environment))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	out := []string{}
	for _, e := range es {
		if !e.IsDir() && strings.HasSuffix(e.Name(), secretSuffix) {
			out = append(out, strings.TrimSuffix(e.Name(), secretSuffix))
		}
	}
	sort.Strings(out)
	return jsonString(out)
}

func paths(v vaultops.Vault) *vault.Paths {
	return &vault.Paths{Secrets: v.SecretsDir, WrappedKeys: v.WrappedKeysDir, Machines: v.MachinesDir}
}

// Reveal decrypts one secret. The environment must be unlocked. In a signed
// vault the secret file is verified first (Signed.RevealSecret: member and
// environment signatures, current key; the S2 "signed vault: ..." texts).
func (c *Client) Reveal(repoID, project, environment, key string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !keyName.MatchString(key) {
		return "", fmt.Errorf("invalid key name %q", key)
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return "", err
	}
	mk, _, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return "", err
	}
	defer clear(mk)
	if sr != nil {
		val, err := sr.sv.RevealSecret(environment, key, mk)
		if err != nil {
			return "", err
		}
		return val, sr.commit()
	}
	es, err := vault.LoadEncryptedSecret(paths(v), environment, key)
	if err != nil {
		return "", err
	}
	return vault.DecryptSecret(mk, es)
}

// Put encrypts value under key in the local clone (Push publishes it). The
// environment must be unlocked. In a signed vault the secret is signed with
// the signing key opened by Unlock (no extra prompt).
func (c *Client) Put(repoID, project, environment, key, value string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !keyName.MatchString(key) {
		return fmt.Errorf("invalid key name %q", key)
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	if sr != nil {
		return c.putSigned(sr, repoID, project, environment, key, value)
	}
	mk, _, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	es, err := vault.EncryptSecret(mk, value)
	if err != nil {
		return err
	}
	return vault.SaveEncryptedSecret(paths(v), environment, key, es)
}

// Delete removes key from the local clone (Push publishes it).
func (c *Client) Delete(repoID, project, environment, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !keyName.MatchString(key) {
		return fmt.Errorf("invalid key name %q", key)
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	if err := c.checkSigned(repoID, project); err != nil {
		return err
	}
	p := paths(v).GetSecretFilePath(environment, key)
	if err := os.Remove(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no secret %q in %s", key, environment)
		}
		return err
	}
	return nil
}

type machineJSON struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	KeyType  string `json:"key_type"`
	HasPQ    bool   `json:"has_pq"`
	// Code is the machine code (vaultops.MachineCode: the combined
	// fingerprint of the record's classical and ML-KEM public keys, short
	// form), "" when the record's keys do not decode.
	Code string `json:"code"`
	// Status is the machine's status in a signed vault (member, pending,
	// not-member, removed, unverified); absent in unsigned vaults.
	Status string `json:"status,omitempty"`
	// Problem is why its machine file does not verify (status unverified).
	Problem string `json:"problem,omitempty"`
	// Tags are the protection tags from the record (keytags.RecordTags, as
	// the CLI's machine list): e.g. ["hw","pq:strongbox"] for an Android
	// phone, ["hw","pq:keychain"] for an iPhone, ["sw","pq:sw"].
	Tags []string `json:"tags"`
}

// ListMachines returns JSON [{"id","hostname","key_type","has_pq","code","tags"}]
// of the repo's machines (the hybrid marker is not a machine). code is the
// machine code the device itself shows (OwnMachine, `pqvolt machine show`),
// "" when the record's keys do not decode. In a signed vault every machine
// file is listed with "status" (member, pending, not-member, removed,
// unverified) and, for an unverified one, "problem" (both absent in unsigned
// vaults).
func (c *Client) ListMachines(repoID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, _, err := c.vaultFor(repoID, "")
	if err != nil {
		return "", err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return "", err
	}
	if sr != nil {
		out, err := signedMachines(sr.sv)
		if err != nil {
			return "", err
		}
		return jsonString(out)
	}
	ms, err := v.ListMachines()
	if err != nil {
		return "", err
	}
	out := []machineJSON{}
	for _, m := range ms {
		out = append(out, newMachineJSON(m, false))
	}
	return jsonString(out)
}

// newMachineJSON: code is the approval code (vaultops.ApprovalCode): in a
// signed vault the v2 code, which also covers the record's signing key.
func newMachineJSON(m *types.MachineInfo, signed bool) machineJSON {
	kt := m.KeyType
	if kt == "" {
		kt = "rsa"
	}
	code, _ := vaultops.ApprovalCode(m, signed)
	return machineJSON{ID: m.ID, Hostname: m.Hostname, KeyType: kt, HasPQ: m.PQ != nil, Code: code, Tags: keytags.RecordTags(m)}
}

// Join registers this device as machineID, used unchanged (build it with
// MachineID; it must be non-empty and pass ValidateMachineName): it creates the ML-KEM seed, seals
// it with s, writes machines/<machineID>.json (key_type from ck, pq block;
// vaultops.AddMachine writes the fail-closed marker first) and pushes it. It
// returns the sealed blob, which the caller must store; the repo never sees
// it. Nothing is published if any step before the push fails; a failed push
// restores the local machine files.
//
// Half-join recovery: if machines/<machineID>.json already exists with the
// same classical public key (the app was killed after the push, before it
// stored the blob, or the push reported an error after landing), Join
// replaces its pq block with a fresh seed, as long as no wrap was made for the
// old one yet. Any other existing machine with that ID is an error, so a
// device never silently gets a second identity.
//
// Signed vault (release 1.0.25.3): the vault ID must be pinned first
// (AddRepoWithVault or TrustVault; else "signed vault: confirm the vault ID
// first" before anything is created), and the machine file is self-signed
// with a fresh signing key (see joinSigned). The return value is unchanged.
func (c *Client) Join(repoID, machineID, hostname string, ck ClassicalKey, s Sealer) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ck == nil || s == nil {
		return nil, errors.New("join: classical key and sealer are required")
	}
	if err := checkName("machine id", machineID); err != nil {
		return nil, err
	}
	if err := ValidateMachineName(machineID); err != nil {
		return nil, err
	}
	v, dir, err := c.vaultFor(repoID, "")
	if err != nil {
		return nil, err
	}
	if err := c.sync(repoID); err != nil {
		return nil, err
	}
	sr, err := c.signedFor(repoID, "")
	if err != nil {
		return nil, err
	}
	if sr != nil {
		return c.joinSigned(sr, machineID, hostname, ck, s)
	}
	der, err := ck.PublicDER()
	if err != nil {
		return nil, fmt.Errorf("join: public key: %w", err)
	}
	ms, err := v.ListMachines()
	if err != nil {
		return nil, err
	}
	rejoin := false
	for _, m := range ms {
		if m.ID != machineID {
			continue
		}
		if m.Fingerprint != hybrid.Fingerprint(der) {
			return nil, fmt.Errorf("machine %s already exists in vault with another key", machineID)
		}
		wraps, err := wrapsFor(dir, machineID)
		if err != nil {
			return nil, err
		}
		if len(wraps) > 0 {
			return nil, fmt.Errorf("machine %s already joined and was granted (%s); its sealed seed is not on this device: remove the machine from the vault first, then join again",
				machineID, strings.Join(wraps, ", "))
		}
		rejoin = true
	}
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	m := &types.MachineInfo{
		ID:          machineID,
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		Hostname:    hostname,
		Description: "Machine: " + hostname,
		CreatedAt:   time.Now().UTC(),
		KeyType:     ck.KeyType(),
		PQ: &types.PQInfo{
			Alg:         model.AlgMLKEM,
			PublicKey:   base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek),
			Sealer:      s.Name(),
		},
	}
	if err := v.CheckWrappable(m); err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		return nil, fmt.Errorf("join: seal: %w", err)
	}

	markerPath := filepath.Join(v.MachinesDir, model.MarkerFileName)
	hadMarker := fileExists(markerPath)
	machinePath := filepath.Join(v.MachinesDir, machineID+".json")
	var original []byte
	if rejoin {
		if original, err = os.ReadFile(machinePath); err != nil {
			return nil, err
		}
		if err := os.Remove(machinePath); err != nil {
			return nil, err
		}
	}
	undo := func() {
		if rejoin {
			writeFileAtomic(machinePath, original, 0o644)
		} else {
			os.Remove(machinePath)
		}
		if !hadMarker {
			os.Remove(markerPath)
		}
	}
	if err := v.AddMachine(m); err != nil {
		undo()
		return nil, err
	}
	rel := []string{relPath(dir, machinePath)}
	if !hadMarker {
		rel = append(rel, relPath(dir, markerPath))
	}
	if err := c.push(repoID, "nvolt: join machine "+machineID, rel); err != nil {
		undo()
		return nil, err
	}
	return blob, nil
}

// joinSigned is Join in a signed vault (pinned): besides the ML-KEM seed it
// creates the device's signing seed, wraps it to the device's own classical
// and pq public keys (members.NewSigningInfo), self-signs the machine file
// with the fresh signing key (nothing is unsealed: no extra prompt), keeps a
// copy of the wrapped seed in <dataDir>/sig/<repoID>/<machineID>.json and
// pushes the machine file. The machine is not a member yet: a member's
// first grant vouches for it. Half-join recovery replaces both the pq and
// the signing block, and only for a machine that is not a member, pending
// member or removed machine of the vault yet and has no wrap.
func (c *Client) joinSigned(sr *signedRepo, machineID, hostname string, ck ClassicalKey, s Sealer) ([]byte, error) {
	repoID := sr.entry.ID
	dir := c.repoDir(repoID)
	der, err := ck.PublicDER()
	if err != nil {
		return nil, fmt.Errorf("join: public key: %w", err)
	}
	ms, err := sr.sv.ListMachines()
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID != machineID {
			continue
		}
		if m.Fingerprint != hybrid.Fingerprint(der) {
			return nil, fmt.Errorf("machine %s already exists in vault with another key", machineID)
		}
		wraps, err := wrapsFor(dir, machineID)
		if err != nil {
			return nil, err
		}
		if len(wraps) > 0 {
			return nil, fmt.Errorf("machine %s already joined and was granted (%s); its sealed seed is not on this device: remove the machine from the vault first, then join again",
				machineID, strings.Join(wraps, ", "))
		}
		if st := memberStatus(sr.sv.State.StatusOf(machineID)); st != statusNotMember {
			return nil, fmt.Errorf("signed vault: machine %s is already %s in this vault and its sealed seed is not on this device: remove the machine from the vault first, then join again",
				machineID, map[string]string{statusMember: "a member", statusPending: "a pending member", statusRemoved: "removed"}[st])
		}
	}
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	m := &types.MachineInfo{
		ID:          machineID,
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		Hostname:    hostname,
		Description: "Machine: " + hostname,
		CreatedAt:   time.Now().UTC(),
		KeyType:     ck.KeyType(),
		PQ: &types.PQInfo{
			Alg:         model.AlgMLKEM,
			PublicKey:   base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek),
			Sealer:      s.Name(),
		},
	}
	if err := sr.sv.CheckWrappable(m); err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	m, key, err := newSigningFor(m)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		return nil, fmt.Errorf("join: seal: %w", err)
	}
	p := &vault.Paths{Machines: sr.sv.MachinesDir}
	machinePath := p.GetMachineInfoPath(machineID)
	original, rerr := os.ReadFile(machinePath)
	hadFile := rerr == nil
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, rerr
	}
	oldSeed, err := c.readLocalSeed(repoID, machineID)
	if err != nil {
		return nil, err
	}
	undo := func() {
		if hadFile {
			writeFileAtomic(machinePath, original, 0o644)
		} else {
			os.Remove(machinePath)
		}
		if oldSeed != nil {
			c.writeLocalSeed(repoID, machineID, oldSeed)
		} else {
			os.Remove(c.sigPath(repoID, machineID))
		}
	}
	if hadFile {
		// the half-joined file is replaced, not merged
		if err := os.Remove(machinePath); err != nil {
			return nil, err
		}
	}
	if err := vault.PublishMachineSigned(p, m, key, sr.sv.VaultID); err != nil {
		undo()
		return nil, err
	}
	if err := c.writeLocalSeed(repoID, machineID, m.Signing.WrappedSeed); err != nil {
		undo()
		return nil, err
	}
	if err := c.push(repoID, "nvolt: join machine "+machineID, []string{relPath(dir, machinePath)}); err != nil {
		undo()
		return nil, err
	}
	return blob, nil
}

// Unlock unseals the device's ML-KEM seed from sealedBlob (the blob Join
// returned) and unwraps env's master key for machineID into memory.
//
// Signed vault: the wrap is verified first, and the device's signing key is
// opened in the same call with the same keys (one Sealer.Unseal: no extra
// biometric prompt); Lock wipes both (see unlockSigned).
func (c *Client) Unlock(repoID, project, environment, machineID string, ck ClassicalKey, s Sealer, sealedBlob []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ck == nil || s == nil {
		return errors.New("unlock: classical key and sealer are required")
	}
	if err := checkName("machine id", machineID); err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	epoch := c.lockEpoch()
	seed, err := seal.UnsealSeed(s, sealedBlob)
	if err != nil {
		return fmt.Errorf("unlock: %w", err)
	}
	pq, _, err := hybrid.NewMLKEMKeyFromSeed(seed)
	clear(seed)
	if err != nil {
		return fmt.Errorf("unlock: %w", err)
	}
	if sr != nil {
		return c.unlockSigned(sr, epoch, project, environment, machineID, ck, pq)
	}
	mk, err := v.Unwrap(environment, machineID, ck, pq)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("machine %s has no access to %s yet: ask another machine to grant it", machineID, environment)
		}
		var nh *vaultops.NonHybridWrapError
		if errors.As(err, &nh) {
			return fmt.Errorf("%w: %s", vaultops.ErrNonHybridWrap, nh.PhoneMessage())
		}
		return err
	}
	return c.storeKey(epoch, repoID, project, environment, machineID, mk, nil)
}

// unlockSigned is Unlock in a signed vault, after the one unseal: the wrap
// is verified (Signed.Unwrap: member and environment signatures, current
// key) and opened, then the device's signing seed (the local copy, else its
// machine file's signing.wrapped_seed) is opened with the same classical key
// and pq key: no second unseal, no extra prompt. Both are stored together. A
// machine without a usable signing key yet (a pending member before
// TrustVault published one) is unlocked for reading; writes then fail.
func (c *Client) unlockSigned(sr *signedRepo, epoch uint64, project, env, machineID string, ck ClassicalKey, pq hybrid.PQKey) error {
	repoID := sr.entry.ID
	mk, err := sr.sv.Unwrap(env, machineID, ck, pq)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("machine %s has no access to %s yet: ask another machine to grant it", machineID, env)
		}
		return err
	}
	signer, err := c.openSigner(sr, machineID, ck, pq)
	if err != nil {
		clear(mk)
		return err
	}
	if err := sr.commit(); err != nil {
		clear(mk)
		signer.Wipe()
		return err
	}
	return c.storeKey(epoch, repoID, project, env, machineID, mk, signer)
}

// openSigner opens machineID's signing key with the device's keys: nil, nil
// when its machine file carries no signing block yet. The seed must derive
// the machine file's published signing key (members.OpenSigningSeed).
func (c *Client) openSigner(sr *signedRepo, machineID string, ck ClassicalKey, pq hybrid.PQKey) (*sign.PrivateKey, error) {
	ms, err := sr.sv.Machines()
	if err != nil {
		return nil, err
	}
	var m *types.MachineInfo
	for _, x := range ms {
		if x.Info.ID == machineID {
			if x.Problem != "" {
				return nil, errors.New(x.Problem)
			}
			m = x.Info
		}
	}
	if m == nil {
		return nil, fmt.Errorf("machine %s not found in vault", machineID)
	}
	if m.Signing == nil {
		return nil, nil
	}
	local, err := c.readLocalSeed(sr.entry.ID, machineID)
	if err != nil {
		return nil, err
	}
	mm := *m
	si := *m.Signing
	if local != nil {
		si.WrappedSeed = local
	}
	mm.Signing = &si
	k, err := members.OpenSigningSeed(&mm, ck, pq)
	if err != nil {
		return nil, fmt.Errorf("signed vault: cannot open this device's signing key: %w", err)
	}
	return k, nil
}

// Grant wraps env's master key for machineID (v2 for machines with a pq
// block, per vault policy otherwise) in the local clone; Push publishes it.
// The environment must be unlocked. Granting an existing grant is a no-op.
//
// Signed vault: a signed version-3 wrap for a member or pending member
// only. Grant never vouches: a machine that is not a member yet is refused
// with the core's "not a member" text (use GrantInfo, then GrantSigned with
// allowVouch true).
func (c *Client) Grant(repoID, project, environment, machineID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := checkName("machine id", machineID); err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	if sr != nil {
		return c.grantSigned(sr, repoID, project, environment, machineID, false, "")
	}
	return c.grantUnsigned(v, repoID, project, environment, machineID)
}

// grantUnsigned is Grant in an unsigned vault (caller holds c.mu).
func (c *Client) grantUnsigned(v vaultops.Vault, repoID, project, environment, machineID string) error {
	mk, grantedBy, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	_, err = v.Grant(environment, machineID, mk, grantedBy)
	return err
}

// wrapsFor lists the repo-relative wrap files of machineID
// (<...>/wrapped_keys/<env>/<machineID>.json) anywhere in the clone.
func wrapsFor(dir, machineID string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == machineID+".json" && filepath.Base(filepath.Dir(filepath.Dir(p))) == vault.WrappedKeysDir {
			out = append(out, relPath(dir, p))
		}
		return nil
	})
	return out, err
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func relPath(base, p string) string {
	r, err := filepath.Rel(base, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return atomicfile.Write(path, data, perm, 0o700)
}
