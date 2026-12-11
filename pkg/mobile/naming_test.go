package mobile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// testVaultID is a valid signed vault ID (sign.VaultID of a fresh key).
func testVaultID(t *testing.T) string {
	t.Helper()
	seed, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	return sign.VaultID(k.Public())
}

func TestMachineIDMatchesCLI(t *testing.T) {
	der, _ := newP256(t).PublicDER()
	fp := Fingerprint(der)
	if fp != hybrid.Fingerprint(der) {
		t.Fatalf("Fingerprint = %q", fp)
	}
	for _, name := range []string{"wvanl-pixel-10", "m-iphone", "x"} {
		if got, want := MachineID(name, fp), vault.GenerateMachineID(name, name, fp); got != want {
			t.Errorf("MachineID(%q) = %q, CLI gives %q", name, got, want)
		}
	}
	if got := MachineID("pc", "SHA256:a/b:c\\d12345"); got != "pc-a_b_c_d" {
		t.Errorf("MachineID suffix mapping = %q", got)
	}
	if got := MachineID("", "SHA256:abcdefghij"); got != "m-abcdefg" {
		t.Errorf("MachineID without name = %q", got)
	}
}

func TestValidateMachineName(t *testing.T) {
	if err := ValidateMachineName("wvanl-pixel-10"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x", "a/b", "a..b", "tab\tname"} {
		if err := ValidateMachineName(bad); err == nil {
			t.Errorf("ValidateMachineName(%q) accepted", bad)
		}
	}
}

func TestSuggestMachineIDPrefixAndName(t *testing.T) {
	list := `[{"id":"wvanl-pixel-1dc14f18","hostname":"Pixel","key_type":"p256","has_pq":true},
	          {"id":"wvanl-mac-ab12cd3","hostname":"mac","key_type":"rsa","has_pq":false}]`
	tests := []struct{ in, want string }{
		{list, "wvanl-"},
		{`["wvanl-pixel-1dc14f18","wvanl-mac-ab12cd3"]`, "wvanl-"},
		{`["m-mac-ab12cd3","m-pc-xyz1234"]`, ""},
		{`[{"id":"wvanl-mac-ab12cd3"}]`, ""},
		{`[]`, ""},
		{``, ""},
		{`not json`, ""},
		{`{"id":"x"}`, ""},
	}
	for _, tt := range tests {
		if got := SuggestMachineIDPrefix(tt.in); got != tt.want {
			t.Errorf("SuggestMachineIDPrefix(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if got := SuggestMachineName(list, "Pixel 10"); got != "wvanl-pixel-10" {
		t.Errorf("SuggestMachineName = %q", got)
	}
	if got := SuggestMachineName(`[]`, "iPhone"); got != "m-iphone" {
		t.Errorf("SuggestMachineName = %q", got)
	}
	if got := SanitizeDeviceName("Pixel 10 Pro"); got != "pixel-10-pro" {
		t.Errorf("SanitizeDeviceName = %q", got)
	}
}

func TestParseLink(t *testing.T) {
	s, err := ParseLink("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo.git&token=ghp_abc")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(s), &got); err != nil {
		t.Fatal(err)
	}
	if got["repo"] != "https://github.com/org/repo" || got["token"] != "ghp_abc" || got["vault_id"] != "" || len(got) != 3 {
		t.Fatalf("ParseLink = %s", s)
	}
	s, err = ParseLink("nvolt://add?repo=https://github.com/org/repo")
	if err != nil || s != `{"repo":"https://github.com/org/repo","token":"","vault_id":""}` {
		t.Fatalf("ParseLink without token = %s, %v", s, err)
	}
	for _, bad := range []string{"", "http://github.com/org/repo", "javascript:alert(1)",
		"nvolt://add?repo=https://evil.com/a/b", "nvolt://add?repo=https://u@github.com/a/b",
		"nvolt://add?repo=https://github.com/a/b&x=1"} {
		if _, err := ParseLink(bad); err == nil {
			t.Errorf("ParseLink(%q) accepted", bad)
		}
	}
}

func TestJoinValidatesMachineName(t *testing.T) {
	_, lm := laptop(t)
	url := newRemote(t, "vault", func(d string) { seedVault(t, d, true, lm) })
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a..b", "tab\tname", "../x"} {
		_, err := c.Join(id, bad, "Pixel", newP256(t), softSealer(t))
		if err == nil || !strings.Contains(err.Error(), "machine") {
			t.Errorf("Join(%q) = %v, want a machine name error", bad, err)
		}
	}
	// The app's chosen ID is used unchanged.
	ck := newP256(t)
	der, _ := ck.PublicDER()
	mid := MachineID("wvanl-pixel-10", Fingerprint(der))
	if _, err := c.Join(id, mid, "Pixel", ck, softSealer(t)); err != nil {
		t.Fatal(err)
	}
	ms, err := c.ListMachines(id)
	if err != nil || !strings.Contains(ms, `"id":"`+mid+`"`) {
		t.Fatalf("machine %s not listed: %s, %v", mid, ms, err)
	}
}

func TestBuildLink(t *testing.T) {
	const tok = "github_pat_11ABCDEFG0123456789_abcdefXYZ"
	for _, repo := range []string{"https://github.com/org/repo", "https://github.com/org/repo.git", " org/repo "} {
		// Repo only by default: no token parameter.
		uri, err := BuildLink(repo, "")
		if err != nil || uri != "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo" {
			t.Fatalf("BuildLink(%q) = %q, %v", repo, uri, err)
		}
		if s, err := ParseLink(uri); err != nil || s != `{"repo":"https://github.com/org/repo","token":"","vault_id":""}` {
			t.Fatalf("round trip = %s, %v", s, err)
		}
		// The token only when asked, and the same bytes as the CLI's builder.
		uri, err = BuildLink(repo, tok)
		if err != nil {
			t.Fatal(err)
		}
		cli, _ := link.Build(repo, tok)
		if uri != cli {
			t.Fatalf("BuildLink = %q, CLI link.Build = %q", uri, cli)
		}
		s, err := ParseLink(uri)
		if err != nil || s != `{"repo":"https://github.com/org/repo","token":"`+tok+`","vault_id":""}` {
			t.Fatalf("round trip with token = %s, %v", s, err)
		}
	}
	// A link carrying a signed vault's ID parses (vault_id).
	vid := testVaultID(t)
	if s, err := ParseLink("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&vault=" + vid); err != nil ||
		s != `{"repo":"https://github.com/org/repo","token":"","vault_id":"`+vid+`"}` {
		t.Fatalf("ParseLink with vault = %s, %v", s, err)
	}
	// Never a QR for another git host (no host tokens in a QR), never a bad
	// token, and the error never echoes the token.
	for _, repo := range []string{"https://gitlab.com/org/repo", "https://git.example.com/a/b", "http://github.com/org/repo", ""} {
		if uri, err := BuildLink(repo, ""); err == nil {
			t.Errorf("BuildLink(%q) = %q, want an error", repo, uri)
		}
		if _, err := BuildLink(repo, tok); err == nil || strings.Contains(err.Error(), tok) {
			t.Errorf("BuildLink(%q, token): %v", repo, err)
		}
	}
	if _, err := BuildLink("org/repo", "glpat-secret value"); err == nil || strings.Contains(err.Error(), "glpat") {
		t.Errorf("bad token: %v", err)
	}
}
