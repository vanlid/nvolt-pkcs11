package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/dotenv"
)

const sampleDotEnv = `# exported from somewhere
export DB_URL="postgres://u:p@h/db"
API_KEY=v2
  SPACED = padded value
SINGLE='it is'
EMPTY=
HASH=a # stays
DUP=first
DUP=second
`

type previewJSON struct {
	New     []string `json:"new"`
	Replace []string `json:"replace"`
}

func preview(t *testing.T, c *Client, id, project, env, text string) previewJSON {
	t.Helper()
	s, err := c.PreviewDotEnv(id, project, env, text)
	if err != nil {
		t.Fatal(err)
	}
	var p previewJSON
	if err := json.Unmarshal([]byte(s), &p); err != nil || p.New == nil || p.Replace == nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}

func TestImportDotEnvMatchesCLIParser(t *testing.T) {
	e := setupOrg(t, true)
	p := preview(t, e.phone, e.phID, "demo", "default", sampleDotEnv)
	if strings.Join(p.New, ",") != "DB_URL,DUP,EMPTY,HASH,SINGLE,SPACED" || strings.Join(p.Replace, ",") != "API_KEY" {
		t.Fatalf("preview %+v", p)
	}
	if err := e.phone.ImportDotEnv(e.phID, "demo", "default", sampleDotEnv); err != nil {
		t.Fatal(err)
	}
	if n := len(js(t)(e.phone.ListKeys(e.phID, "demo", "default"))); n != 7 {
		t.Fatalf("%d keys", n)
	}
	// exactly what `pqvolt push -f` reads from the same file
	f := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(f, []byte(sampleDotEnv), 0o600)
	cli, err := vault.ParseEnvFile(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, k := range js(t)(e.phone.ListKeys(e.phID, "demo", "default")) {
		v, err := e.phone.Reveal(e.phID, "demo", "default", k)
		if err != nil {
			t.Fatal(err)
		}
		got[k] = v
	}
	if !reflect.DeepEqual(got, cli) {
		t.Fatalf("app %q\ncli %q", got, cli)
	}
	if got["DB_URL"] != "postgres://u:p@h/db" || got["DUP"] != "second" || got["SPACED"] != "padded value" || got["HASH"] != "a # stays" {
		t.Fatalf("values %q", got)
	}
	// and the export is what `pqvolt pull` prints
	out, err := e.phone.ExportDotEnv(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	cliOut, err1 := vault.FormatEnvOutput(cli)
	appOut, err2 := dotenv.Format(got)
	if err1 != nil || err2 != nil || out != cliOut || out != appOut {
		t.Fatalf("export\n%s", out)
	}
	if !strings.HasPrefix(out, "API_KEY='v2'\nDB_URL='postgres://u:p@h/db'\nDUP='second'\nEMPTY=''\nHASH='a # stays'\n") {
		t.Fatalf("export order/format\n%s", out)
	}
}

func TestImportExportRoundTrip(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	if err := e.phone.ImportDotEnv(e.phID, "demo", "default", sampleDotEnv); err != nil {
		t.Fatal(err)
	}
	out, err := e.phone.ExportDotEnv(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.phone.CreateEnvironment(e.phID, "demo", "copy", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.ImportDotEnv(e.phID, "demo", "copy", out); err != nil {
		t.Fatal(err)
	}
	again, err := e.phone.ExportDotEnv(e.phID, "demo", "copy")
	if err != nil || again != out {
		t.Fatalf("round trip differs: %v\n%s\n%s", err, out, again)
	}
}

func TestDotEnvRefusalsWriteNothing(t *testing.T) {
	e := setupOrg(t, true)
	dir := e.phone.repoDir(e.phID)
	before := snapshotClone(t, dir)
	for _, tc := range []struct{ text, want string }{
		{"", "no KEY=VALUE"},
		{"# only a comment\n\n", "no KEY=VALUE"},
		{"GOOD=1\nsupersecret\n", "line 2"},
		{"=supersecret", "empty key at line 1"},
		{"GOOD=1\n9BAD=supersecret", "invalid key name at line 2"},
		{"my secret=supersecret", "invalid key name at line 1"},
	} {
		_, perr := e.phone.PreviewDotEnv(e.phID, "demo", "default", tc.text)
		ierr := e.phone.ImportDotEnv(e.phID, "demo", "default", tc.text)
		for _, err := range []error{perr, ierr} {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%q: %v (want %q)", tc.text, err, tc.want)
				continue
			}
			if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "my secret") {
				t.Errorf("error echoes the text: %v", err)
			}
		}
	}
	var many strings.Builder
	for i := 0; i <= maxDotEnvKeys; i++ {
		many.WriteString("K" + strings.Repeat("x", i%7) + string(rune('A'+i%26)) + "_" + itoa(i) + "=v\n")
	}
	if err := e.phone.ImportDotEnv(e.phID, "demo", "default", many.String()); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("too many keys: %v", err)
	}
	locked := NewClient(t.TempDir(), "")
	lid, _ := locked.AddRepo(e.url)
	if err := locked.ImportDotEnv(lid, "demo", "default", "A=1"); !errors.Is(err, errLocked) {
		t.Errorf("locked import: %v", err)
	}
	if _, err := locked.ExportDotEnv(lid, "demo", "default"); !errors.Is(err, errLocked) {
		t.Errorf("locked export: %v", err)
	}
	// preview needs no unlock
	if p := preview(t, locked, lid, "demo", "default", "API_KEY=x\nNEW=y"); len(p.New) != 1 || len(p.Replace) != 1 {
		t.Errorf("locked preview %+v", p)
	}
	if _, err := e.phone.PreviewDotEnv(e.phID, "demo", "../x", "A=1"); err == nil {
		t.Error("bad env accepted")
	}
	after := snapshotClone(t, dir)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}

func TestExportEmptyEnv(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	if err := e.phone.CreateEnvironment(e.phID, "demo", "empty", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.ExportDotEnv(e.phID, "demo", "empty"); err == nil || !strings.Contains(err.Error(), "no secrets") {
		t.Fatalf("empty export: %v", err)
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
