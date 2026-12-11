package sigvectors

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// KindSignedVault is a small signed project vault (kind "signed-vault").
const KindSignedVault = "signed-vault"

// VaultMachine is the TEST-ONLY machine whose keys open the vector's wrap.
type VaultMachine struct {
	ID        string    `json:"id"`
	Classical Classical `json:"classical"`
	PQ        PQ        `json:"pq"`
}

// ExpectMember is one expected membership status.
type ExpectMember struct {
	MachineID string `json:"machine_id"`
	Status    string `json:"status"`
}

// ExpectSecret is the secret the machine must reveal.
type ExpectSecret struct {
	Env   string `json:"env"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

// VaultExpect is what a signed-vault vector must give.
type VaultExpect struct {
	Members []ExpectMember `json:"members"`
	Secret  ExpectSecret   `json:"secret"`
}

// DeleteMember removes a top-level JSON member of a file.
type DeleteMember struct {
	Path   string `json:"path"`
	Member string `json:"member"`
}

// SetString sets a top-level string member of a file.
type SetString struct {
	Path  string `json:"path"`
	Field string `json:"field"`
	Value string `json:"value"`
}

// VaultNegative is a change to the vault (or the pinned ID) after which the
// check must fail.
type VaultNegative struct {
	Why           string        `json:"why"`
	Swap          []string      `json:"swap,omitempty"`
	DeleteMember  *DeleteMember `json:"delete_member,omitempty"`
	SetString     *SetString    `json:"set_string,omitempty"`
	PinnedVaultID string        `json:"pinned_vault_id,omitempty"`
}

// SignedVaultVector (kind "signed-vault"): the files of a signed project
// vault (logical path → exact content), the pinned vault ID, a member's
// TEST-ONLY keys and what must come out: every file verifies, the member
// statuses, and the secret through the machine's wrap. Every negative must
// fail.
type SignedVaultVector struct {
	Header
	Layout        string            `json:"layout"`
	Files         map[string]string `json:"files"`
	PinnedVaultID string            `json:"pinned_vault_id"`
	Machine       VaultMachine      `json:"machine"`
	Expect        VaultExpect       `json:"expect"`
	Negatives     []VaultNegative   `json:"negatives"`
}

// checkVaultFiles writes files into a temporary project vault (content root
// <tmp>/.nvolt) and checks it: OpenSigned with the pinned ID, VerifyAll
// without problems, the member statuses, Unwrap with the machine's keys and
// RevealSecret.
func checkVaultFiles(v *SignedVaultVector, files map[string]string, pinned string) error {
	if v.Layout != members.LayoutProject {
		return fmt.Errorf("unsupported layout %q", v.Layout)
	}
	tmp, err := os.MkdirTemp("", "pqvolt-signed-vector-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	root := filepath.Join(tmp, ".nvolt")
	for lp, content := range files {
		p := filepath.Join(root, filepath.FromSlash(lp))
		if rel, err := filepath.Rel(root, p); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("bad file path %q", lp)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
	}
	vault := vaultops.Vault{
		MachinesDir:    filepath.Join(root, "machines"),
		WrappedKeysDir: filepath.Join(root, "wrapped_keys"),
		SecretsDir:     filepath.Join(root, "secrets"),
	}
	tr := trust.New("vector")
	if err := tr.Pin(pinned); err != nil {
		return err
	}
	s, err := vaultops.OpenSigned(vault, tr)
	if err != nil {
		return err
	}
	probs, err := s.VerifyAll()
	if err != nil {
		return err
	}
	if len(probs) > 0 {
		return fmt.Errorf("%s: %s", probs[0].Path, probs[0].Reason)
	}
	for _, m := range v.Expect.Members {
		if got := s.State.StatusOf(m.MachineID); string(got) != m.Status {
			return fmt.Errorf("machine %s is %s, want %s", m.MachineID, got, m.Status)
		}
	}
	ck, err := classicalKey(v.Machine.Classical)
	if err != nil {
		return err
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(v.Machine.PQ.SeedB64)
	if err != nil {
		return err
	}
	if !bytes.Equal(ek, v.Machine.PQ.EncapsulationKey) {
		return mismatch("machine.pq.encapsulation_key_b64")
	}
	mk, err := s.Unwrap(v.Expect.Secret.Env, v.Machine.ID, ck, pq)
	if err != nil {
		return err
	}
	defer clear(mk)
	got, err := s.RevealSecret(v.Expect.Secret.Env, v.Expect.Secret.Key, mk)
	if err != nil {
		return err
	}
	if got != v.Expect.Secret.Value {
		return mismatch("expect.secret.value")
	}
	return nil
}

func editJSON(content string, edit func(m map[string]json.RawMessage) error) (string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(content), &m); err != nil {
		return "", err
	}
	if err := edit(m); err != nil {
		return "", err
	}
	b, err := json.Marshal(m)
	return string(b), err
}

// applyNegative returns the vector's files and pinned ID changed by n.
func applyNegative(v *SignedVaultVector, n VaultNegative) (map[string]string, string, error) {
	files := make(map[string]string, len(v.Files))
	for k, c := range v.Files {
		files[k] = c
	}
	pinned := v.PinnedVaultID
	changed := false
	if len(n.Swap) == 2 {
		a, b := n.Swap[0], n.Swap[1]
		ca, okA := files[a]
		cb, okB := files[b]
		if !okA || !okB {
			return nil, "", errors.New("swap: missing file")
		}
		files[a], files[b] = cb, ca
		changed = true
	}
	if d := n.DeleteMember; d != nil {
		c, ok := files[d.Path]
		if !ok {
			return nil, "", errors.New("delete_member: missing file")
		}
		out, err := editJSON(c, func(m map[string]json.RawMessage) error {
			if _, ok := m[d.Member]; !ok {
				return errors.New("delete_member: no such member")
			}
			delete(m, d.Member)
			return nil
		})
		if err != nil {
			return nil, "", err
		}
		files[d.Path], changed = out, true
	}
	if s := n.SetString; s != nil {
		c, ok := files[s.Path]
		if !ok {
			return nil, "", errors.New("set_string: missing file")
		}
		out, err := editJSON(c, func(m map[string]json.RawMessage) error {
			b, _ := json.Marshal(s.Value)
			if string(m[s.Field]) == string(b) {
				return errors.New("set_string: value unchanged")
			}
			m[s.Field] = b
			return nil
		})
		if err != nil {
			return nil, "", err
		}
		files[s.Path], changed = out, true
	}
	if n.PinnedVaultID != "" {
		if n.PinnedVaultID == pinned {
			return nil, "", errors.New("pinned_vault_id unchanged")
		}
		pinned, changed = n.PinnedVaultID, true
	}
	if !changed {
		return nil, "", errors.New("negative changes nothing")
	}
	return files, pinned, nil
}

func checkSignedVault(v *SignedVaultVector) error {
	if err := checkVaultFiles(v, v.Files, v.PinnedVaultID); err != nil {
		return err
	}
	if len(v.Negatives) == 0 {
		return errors.New("no negatives")
	}
	for _, n := range v.Negatives {
		files, pinned, err := applyNegative(v, n)
		if err != nil {
			return fmt.Errorf("negative %q: %w", n.Why, err)
		}
		if checkVaultFiles(v, files, pinned) == nil {
			return fmt.Errorf("negative %q: the changed vault still checks", n.Why)
		}
	}
	return nil
}
