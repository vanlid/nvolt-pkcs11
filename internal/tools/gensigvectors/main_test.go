package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sigvectors"
)

var (
	committed = filepath.Join("..", "..", "..", "testdata", "vectors", "signed")
	inputs    = filepath.Join("..", "..", "..", "testdata", "vectors")
)

// The deterministic kinds regenerate byte for byte; the seed wraps (ML-KEM
// encapsulation is randomized) are decrypt-only and checked by sigvectors.
func TestGeneratorMatchesCommitted(t *testing.T) {
	out := t.TempDir()
	n, err := generate(out, inputs, false, deterministicKinds)
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("wrote %d files, want 5", n)
	}
	for _, f := range []string{"sign-derive.json", "env-key.json", "vault-id.json", "canon.json", "signed-file.json"} {
		got, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(committed, f))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: generator writes different bytes", f)
		}
	}
}

func TestGenMarksTestOnly(t *testing.T) {
	out := t.TempDir()
	if _, err := generate(out, inputs, false, nil); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(out, "*.json"))
	if len(files) != 7 {
		t.Fatalf("files %v", files)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var h sigvectors.Header
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatal(err)
		}
		if !h.TestOnly || !strings.HasPrefix(h.Description, sigvectors.TestOnlyNote) || h.Schema != sigvectors.Schema {
			t.Fatalf("%s: not marked test-only: %+v", f, h)
		}
		if err := sigvectors.Check(raw); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	// Existing files are kept without -force.
	if n, err := generate(out, inputs, false, nil); err != nil || n != 0 {
		t.Fatalf("second run wrote %d (%v)", n, err)
	}
}
