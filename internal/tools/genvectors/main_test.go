package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed vectors are exactly what this generator emits for their
// content: re-marshalling each file through the generator's type reproduces
// it byte for byte (field order, test_only flag, description note).
func TestCommittedVectorsMatchGeneratorFormat(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "vectors", "*.json"))
	if err != nil || len(files) != 13 {
		t.Fatalf("vector files: %v %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v vector
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if !v.TestOnly || !strings.HasPrefix(v.Description, testOnlyNote) {
			t.Fatalf("%s: missing test-only marking", f)
		}
		out, err := json.MarshalIndent(&v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(out, '\n'), b) {
			t.Fatalf("%s: generator would write different bytes", filepath.Base(f))
		}
	}
}

func TestGenMarksTestOnly(t *testing.T) {
	v, err := gen(spec{"p256", "p256", 0, false}, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	if !v.TestOnly || !strings.HasPrefix(v.Description, testOnlyNote) {
		t.Fatalf("gen output not marked test-only: %+v", v)
	}
}
