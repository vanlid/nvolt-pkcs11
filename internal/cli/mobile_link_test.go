package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/mobile"
	"github.com/spf13/pflag"
	"rsc.io/qr"
)

const linkTestToken = "github_pat_11AAAAAAA0secretSECRET_xyz"

// decodeQR turns the rendered half-block QR (ANSI or plain) back into its
// module matrix, so the test can compare it with qr.Encode(uri).
func decodeQR(t *testing.T, out string, plain bool) [][]bool {
	t.Helper()
	var rows [][]bool
	for _, line := range strings.Split(out, "\n") {
		ansi := strings.Contains(line, ansiQROn)
		line = strings.ReplaceAll(line, ansiQROn, "")
		line = strings.ReplaceAll(line, ansiQROff, "")
		if !ansi && !strings.ContainsAny(line, "█▀▄") {
			continue
		}
		var top, bot []bool
		for _, r := range strings.TrimRight(line, "\r") {
			var tDark, bDark bool
			switch r {
			case '█':
				tDark, bDark = true, true
			case '▀':
				tDark = true
			case '▄':
				bDark = true
			case ' ':
			default:
				t.Fatalf("unexpected rune %q in QR line %q", r, line)
			}
			if plain { // plain: blocks are light modules
				tDark, bDark = !tDark, !bDark
			}
			top, bot = append(top, tDark), append(bot, bDark)
		}
		rows = append(rows, top, bot)
	}
	return rows
}

func checkQR(t *testing.T, out, uri string, plain bool) {
	t.Helper()
	c, err := qr.Encode(uri, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	got := decodeQR(t, out, plain)
	n := c.Size + 2*qrQuiet
	if len(got) < n {
		t.Fatalf("QR has %d rows, want %d", len(got), n)
	}
	for y := 0; y < n; y++ {
		if len(got[y]) != n {
			t.Fatalf("QR row %d has %d modules, want %d", y, len(got[y]), n)
		}
		for x := 0; x < n; x++ {
			if want := c.Black(x-qrQuiet, y-qrQuiet); got[y][x] != want {
				t.Fatalf("QR module (%d,%d) = %v, want %v: the QR does not encode %q", x, y, got[y][x], want, uri)
			}
		}
	}
}

func noToken() (string, error) { return "", errors.New("must not be called") }

func TestMobileLinkNoToken(t *testing.T) {
	for _, plain := range []bool{false, true} {
		var buf bytes.Buffer
		if err := runMobileLink(&buf, "org/repo", "", false, plain, noToken); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		uri := "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo"
		if !strings.Contains(out, uri) {
			t.Fatalf("output lacks the plain URI %s:\n%s", uri, out)
		}
		if strings.Contains(out, "token") && strings.Contains(out, "WARNING") {
			t.Fatalf("no-token output warns about a token:\n%s", out)
		}
		checkQR(t, out, uri, plain)
		l, err := link.Parse(uri)
		if err != nil || l.Repo != "https://github.com/org/repo" {
			t.Fatalf("round trip: %+v %v", l, err)
		}
		if _, err := mobile.ParseLink(uri); err != nil {
			t.Fatalf("mobile.ParseLink: %v", err)
		}
	}
}

func TestMobileLinkWithToken(t *testing.T) {
	var buf bytes.Buffer
	read := func() (string, error) { return linkTestToken, nil }
	if err := runMobileLink(&buf, "https://github.com/org/repo.git", "", true, false, read); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, linkTestToken) {
		t.Fatalf("the token appears in the text output:\n%s", out)
	}
	for _, want := range []string{"WARNING", "secret", "photograph", "keeps using this token", "revoke the token"} {
		if !strings.Contains(out, want) {
			t.Fatalf("token warning lacks %q:\n%s", want, out)
		}
	}
	full := "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&token=" + linkTestToken
	checkQR(t, out, full, false)
	if !strings.Contains(out, "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo\n") {
		t.Fatalf("output lacks the token-free URI line:\n%s", out)
	}
	s, err := mobile.ParseLink(full)
	if err != nil || !strings.Contains(s, linkTestToken) {
		t.Fatalf("mobile.ParseLink(full) = %s, %v", s, err)
	}
}

func TestMobileLinkRefuses(t *testing.T) {
	for _, repo := range []string{"", "http://github.com/org/repo", "https://gitlab.com/org/repo",
		"https://user@github.com/org/repo", "git@github.com:org/repo.git", "org", "org/repo/x"} {
		var buf bytes.Buffer
		if err := runMobileLink(&buf, repo, "", false, false, noToken); err == nil {
			t.Errorf("repo %q accepted:\n%s", repo, buf.String())
		}
		if strings.ContainsAny(buf.String(), "█▀▄") {
			t.Errorf("repo %q: QR printed despite the error", repo)
		}
	}
	// Bad or empty token: refused without echoing it.
	for _, tok := range []string{"", "bad token!"} {
		var buf bytes.Buffer
		read := func() (string, error) { return tok, nil }
		err := runMobileLink(&buf, "org/repo", "", true, false, read)
		if err == nil || (tok != "" && strings.Contains(err.Error(), tok)) {
			t.Errorf("token %q: err = %v", tok, err)
		}
	}
}

func TestMobileLinkTokenSource(t *testing.T) {
	// No flag can carry the token in argv (--vault-id carries a vault ID,
	// checked by sign.CheckVaultID: no token can pass it).
	mobileLinkCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "repo" && f.Name != "with-token" && f.Name != "vault-id" {
			t.Errorf("unexpected flag --%s", f.Name)
		}
	})
	if f := mobileLinkCmd.Flags().Lookup("with-token"); f == nil || f.Value.Type() != "bool" {
		t.Fatal("--with-token must be a bool flag")
	}
	if mobileLinkCmd.Args == nil || mobileLinkCmd.Args(mobileLinkCmd, []string{linkTestToken}) == nil {
		t.Fatal("positional arguments (a token in argv) must be refused")
	}
	t.Setenv("NVOLT_GITHUB_TOKEN", linkTestToken)
	if got, err := readGitHubToken(); err != nil || got != linkTestToken {
		t.Fatalf("readGitHubToken from env = %q, %v", got, err)
	}
	t.Setenv("NVOLT_GITHUB_TOKEN", "")
	// No env token and no terminal to prompt on is an error.
	orig := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	defer func() { stdinIsTerminal = orig }()
	if _, err := readGitHubToken(); err == nil {
		t.Fatal("no env token and no terminal must fail")
	}
}

// The warning must never tell the user to delete the token the app keeps using.
func TestMobileLinkWarningKeepsToken(t *testing.T) {
	var buf bytes.Buffer
	read := func() (string, error) { return linkTestToken, nil }
	if err := runMobileLink(&buf, "org/repo", "", true, true, read); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); strings.Contains(out, "delete the token") {
		t.Fatalf("warning still says to delete the token the app uses:\n%s", out)
	}
	if strings.Contains(mobileLinkCmd.Long, "delete the token afterwards") {
		t.Fatalf("help text still says to delete the token afterwards")
	}
}

// The CLI and the apps' "Show QR" encode the same link: runMobileLink's QR is
// exactly mobile.BuildLink's output, with and without the token.
func TestMobileLinkMatchesAppBuilder(t *testing.T) {
	testhome.Set(t, t.TempDir()) // no pinned vault ID: no vault parameter
	for _, withToken := range []bool{false, true} {
		var buf bytes.Buffer
		read := func() (string, error) { return linkTestToken, nil }
		if err := runMobileLink(&buf, "https://github.com/org/repo.git", "", withToken, true, read); err != nil {
			t.Fatal(err)
		}
		tok := ""
		if withToken {
			tok = linkTestToken
		}
		app, err := mobile.BuildLink("https://github.com/org/repo", tok)
		if err != nil {
			t.Fatal(err)
		}
		checkQR(t, buf.String(), app, true)
	}
}

func TestMobileLinkIncludesPinnedVaultID(t *testing.T) {
	testhome.Set(t, t.TempDir())
	id := otherVaultID(t)
	// pinned for the org vault cloned from that repo (ssh remote)
	loc := trust.LocationKey("git@github.com:org/repo.git", "", "/x")
	if loc != trust.LocationKey("https://github.com/org/repo", "", "") {
		t.Fatalf("ssh and https remotes name different locations: %s", loc)
	}
	tp, _ := vault.TrustPath(loc)
	tr := trust.New(loc)
	if err := tr.Pin(id); err != nil {
		t.Fatal(err)
	}
	if err := tr.Save(tp); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := runMobileLink(&buf, "org/repo", "", false, true, noToken); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	uri := "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&vault=" + id
	if !strings.Contains(out, uri) || !strings.Contains(out, "Vault ID: "+sign.ShortVaultID(id)) {
		t.Fatalf("output:\n%s", out)
	}
	checkQR(t, out, uri, true)
	// a different --vault-id than the pinned one is refused
	buf.Reset()
	if err := runMobileLink(&buf, "org/repo", otherVaultID(t), false, true, noToken); !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("mismatching --vault-id: %v", err)
	}
}

func TestMobileLinkUnsignedNoVault(t *testing.T) {
	testhome.Set(t, t.TempDir())
	var buf bytes.Buffer
	if err := runMobileLink(&buf, "org/repo", "", false, true, noToken); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "&vault=") || !strings.Contains(out, "Vault ID not included (vault unknown here or unsigned): the app will show the vault ID and ask.") {
		t.Fatalf("output:\n%s", out)
	}
	// an explicit --vault-id without a pin is used as given
	id := otherVaultID(t)
	buf.Reset()
	if err := runMobileLink(&buf, "org/repo", id, false, true, noToken); err != nil || !strings.Contains(buf.String(), "&vault="+id) {
		t.Fatalf("--vault-id: %v\n%s", err, buf.String())
	}
}
