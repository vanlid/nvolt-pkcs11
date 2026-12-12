package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var signedVectorsDir = filepath.Join("..", "..", "testdata", "vectors", "signed")

func signedVectorFiles(t *testing.T) []json.RawMessage {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(signedVectorsDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("signed vectors: %v %v", files, err)
	}
	var out []json.RawMessage
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func TestRunSignedVectorsDir(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	if got, err := c.RunSignedVectors(signedVectorsDir); err != nil || got != "ok 8" {
		t.Fatalf("dir: %q %v", got, err)
	}
}

func TestRunSignedVectorsJSONArray(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	arr := signedVectorFiles(t)
	all, _ := json.Marshal(arr)
	if got, err := c.RunSignedVectors(string(all)); err != nil || got != "ok 8" {
		t.Fatalf("json array: %q %v", got, err)
	}
	if got, err := c.RunSignedVectors(string(arr[0])); err != nil || got != "ok 1" {
		t.Fatalf("one object: %q %v", got, err)
	}
}

func TestRunSignedVectorsRejectsTampered(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	for _, raw := range signedVectorFiles(t) {
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if v["kind"] != "env-key" {
			continue
		}
		// flip the master-key ID: the derived ID no longer matches
		id, _ := v["master_key_id"].(string)
		if id == "" {
			t.Fatalf("env-key vector without master_key_id: %v", v)
		}
		repl := "0"
		if id[0] == '0' {
			repl = "1"
		}
		v["master_key_id"] = repl + id[1:]
		bad, _ := json.Marshal(v)
		if _, err := c.RunSignedVectors(string(bad)); err == nil {
			t.Fatal("tampered signed vector passed")
		}
		return
	}
	t.Fatal("no env-key vector found")
}

func TestRunSignedVectorsEmpty(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	if _, err := c.RunSignedVectors(t.TempDir()); err == nil || !strings.Contains(err.Error(), "none found") {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := c.RunSignedVectors("[]"); err == nil {
		t.Fatal("empty array passed")
	}
}

// RunVectors keeps seeing only the plan-A vectors (it never reads signed/).
func TestRunVectorsUnchanged(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	if got, err := c.RunVectors(filepath.Join("..", "..", "testdata", "vectors")); err != nil || got != "ok 13" {
		t.Fatalf("RunVectors: %q %v", got, err)
	}
}
