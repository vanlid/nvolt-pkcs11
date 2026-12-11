package mobile

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/dotenv"
	"github.com/iluxav/nvolt/pkg/types"
)

// .env import and export for the apps (25.3): the CLI's `push -f` parser and
// `pull` writer (pkg/core/dotenv), so a pasted file gives exactly the secrets
// `pqvolt push -f` would, and an export is what `pqvolt pull -w` writes.

// maxDotEnvKeys bounds one import (a pasted text, not a bulk tool).
const maxDotEnvKeys = 1000

// parseDotEnv parses text with the CLI's rules and checks every key against
// the apps' key-name rule (Put). Errors name the line number only, never a
// line's text (it may hold a value).
func parseDotEnv(text string) ([]dotenv.Entry, error) {
	es, err := dotenv.Parse(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, errors.New("no KEY=VALUE lines found")
	}
	if len(es) > maxDotEnvKeys {
		return nil, fmt.Errorf("too many keys (%d, at most %d per import)", len(es), maxDotEnvKeys)
	}
	for i, e := range es {
		if !keyName.MatchString(e.Key) {
			return nil, fmt.Errorf("key number %d is not a valid key name (letters, digits, '_', '.', '-'; not starting with a digit, '.' or '-')", i+1)
		}
	}
	return es, nil
}

type dotEnvPreviewJSON struct {
	New     []string `json:"new"`
	Replace []string `json:"replace"`
}

// PreviewDotEnv parses text (.env, the CLI's rules) and returns JSON
// {"new":[...],"replace":[...]}: the key names (never values) it would add to
// environment and the existing ones it would overwrite, each sorted. Needs no
// Unlock. Errors never contain the text.
func (c *Client) PreviewDotEnv(repoID, project, environment, text string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Names only: the same in signed vaults once the vault ID is confirmed.
	if err := c.checkSigned(repoID, project); err != nil {
		return "", err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	es, err := parseDotEnv(text)
	if err != nil {
		return "", err
	}
	out := dotEnvPreviewJSON{New: []string{}, Replace: []string{}}
	for _, e := range es {
		if fileExists(paths(v).GetSecretFilePath(environment, e.Key)) {
			out.Replace = append(out.Replace, e.Key)
		} else {
			out.New = append(out.New, e.Key)
		}
	}
	sort.Strings(out.New)
	sort.Strings(out.Replace)
	return jsonString(out)
}

// ImportDotEnv encrypts every KEY=VALUE of text (.env, the CLI's rules: as
// `pqvolt push -f`) into environment in the local clone; Push publishes it.
// Existing keys are overwritten, other keys are kept. All values are
// encrypted before the first file is written; a write error part way leaves
// the earlier keys written (like a series of Puts) and is reported. The
// environment must be unlocked. Errors never contain the text. (The count
// of keys written is PreviewDotEnv's new + replace.)
func (c *Client) ImportDotEnv(repoID, project, environment, text string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return err
	}
	es, err := parseDotEnv(text)
	if err != nil {
		return err
	}
	if sr != nil {
		return c.importDotEnvSigned(sr, repoID, project, environment, es)
	}
	mk, _, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return err
	}
	defer clear(mk)
	if err := v.CheckNoRotationLeftovers(); err != nil {
		return err
	}
	enc := make([]*types.EncryptedSecret, len(es))
	for i, e := range es {
		if enc[i], err = vault.EncryptSecret(mk, e.Value); err != nil {
			return fmt.Errorf("encrypt %s: %w", e.Key, err)
		}
	}
	for i, e := range es {
		if err := vault.SaveEncryptedSecret(paths(v), environment, e.Key, enc[i]); err != nil {
			return fmt.Errorf("save %s: %w (%d of %d keys written)", e.Key, err, i, len(es))
		}
	}
	return nil
}

// ExportDotEnv decrypts every secret of environment and returns it as .env
// text, sorted by key, exactly as `pqvolt pull -w` writes it. The text holds
// every value: the apps put it on the clipboard only (expiring), never on
// screen or in logs. The environment must be unlocked. A secret that does not
// decrypt fails the whole export (naming the key). An environment without
// secrets is an error.
func (c *Client) ExportDotEnv(repoID, project, environment string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sr, err := c.signedFor(repoID, project)
	if err != nil {
		return "", err
	}
	v, _, err := c.envVault(repoID, project, environment)
	if err != nil {
		return "", err
	}
	if sr != nil {
		return c.exportDotEnvSigned(sr, repoID, project, environment)
	}
	mk, _, err := c.masterKey(repoID, project, environment)
	if err != nil {
		return "", err
	}
	defer clear(mk)
	es, err := os.ReadDir(paths(v).GetSecretsPath(environment))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	out := map[string]string{}
	for _, e := range es {
		if e.IsDir() || !strings.HasSuffix(e.Name(), secretSuffix) {
			continue
		}
		key := strings.TrimSuffix(e.Name(), secretSuffix)
		if !keyName.MatchString(key) {
			continue // a file name that is no key name cannot inject a line (review 25.4 C-N3)
		}
		enc, err := vault.LoadEncryptedSecret(paths(v), environment, key)
		if err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
		val, err := vault.DecryptSecret(mk, enc)
		if err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
		out[key] = val
	}
	if len(out) == 0 {
		return "", fmt.Errorf("no secrets in %s", environment)
	}
	return dotenv.Format(out), nil
}
