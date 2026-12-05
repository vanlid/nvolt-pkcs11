package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestMigrationPINChooser(t *testing.T) {
	oldRead := readNewPIN
	t.Cleanup(func() { readNewPIN = oldRead; migrateNewPIN, migrateKeepPIN = false, false })
	var prompts []string
	answer := ""
	readNewPIN = func(prompt string, allowEmpty bool) (string, error) {
		prompts = append(prompts, prompt)
		return answer, nil
	}
	cases := []struct {
		name, mode, answer, env string
		newPIN, keep            bool
		want, note              string
		prompted                bool
	}{
		{name: "prompt Enter keeps", mode: "prompt", answer: "", want: "old", note: "set-pin", prompted: true},
		{name: "prompt new PIN", mode: "prompt", answer: "n3wPIN", want: "n3wPIN", prompted: true},
		{name: "env never prompts", mode: "env", want: "old", note: "pqvolt pkcs11 set-pin"},
		{name: "none never prompts", mode: "none", want: "old", note: "pqvolt pkcs11 set-pin"},
		{name: "--keep-pin", mode: "prompt", keep: true, want: "old", note: "set-pin"},
		{name: "--new-pin env var", mode: "env", newPIN: true, env: "fromEnv1", want: "fromEnv1", note: "NVOLT_PKCS11_PIN"},
		{name: "--new-pin prompt", mode: "env", newPIN: true, answer: "typed99", want: "typed99", prompted: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			prompts, answer = nil, c.answer
			migrateNewPIN, migrateKeepPIN = c.newPIN, c.keep
			t.Setenv("NVOLT_PKCS11_NEW_PIN", c.env)
			got, note, err := migrationPINChooser(c.mode)("old")
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want || (c.note != "" && !strings.Contains(note, c.note)) || (len(prompts) > 0) != c.prompted {
				t.Fatalf("got %q note %q prompts %v", got, note, prompts)
			}
			if c.mode == "prompt" && !c.keep && !strings.Contains(strings.Join(prompts, ""), "Enter = keep the current one") {
				t.Fatalf("prompt text: %v", prompts)
			}
		})
	}
	readNewPIN = func(string, bool) (string, error) { return "", errors.New("no tty") }
	migrateNewPIN, migrateKeepPIN = false, false
	if _, _, err := migrationPINChooser("prompt")("old"); err == nil {
		t.Fatal("a prompt failure must abort the migration (nothing changed yet)")
	}
}

// Review 5: the Replaces chain of a pq key.
func TestReplacedKeys(t *testing.T) {
	old := &types.PQInfo{Fingerprint: "B", Replaces: []string{"A"}}
	if got := replacedKeys(old, "C", true); strings.Join(got, ",") != "B,A" {
		t.Fatalf("new key: %v", got)
	}
	if got := replacedKeys(old, "B", false); strings.Join(got, ",") != "A" {
		t.Fatalf("same key: %v", got)
	}
	if got := replacedKeys(old, "X", false); got != nil {
		t.Fatalf("home lists another key: %v", got)
	}
	if got := replacedKeys(nil, "C", true); got != nil {
		t.Fatalf("first key: %v", got)
	}
}
