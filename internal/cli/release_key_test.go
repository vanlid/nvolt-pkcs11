package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

const rkReleaseJSON = `{"schema": 2, "release": "v1.0.25.3-rc1", "channel": "rc", "base": "1.0.25.3", "build": 7, "commit": "0123456789abcdef0123456789abcdef01234567",
 "assets": [{"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "1111111111111111111111111111111111111111111111111111111111111111", "size": 1}]}
`

func TestReleaseKeyGenerateSignVerify(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "keys", "release.key")
	var out bytes.Buffer
	if err := releaseKeyGenerate(&out, key); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	k, err := release.LoadSigningKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// The private key never reaches stdout; the public line does.
	raw, _ := os.ReadFile(key)
	seedLine := strings.Split(string(raw), "\n")[1]
	if strings.Contains(out.String(), seedLine) {
		t.Fatal("generate printed the private key")
	}
	if !strings.Contains(out.String(), release.GoLiteral(k.Public())) {
		t.Fatalf("output lacks the public key line:\n%s", out.String())
	}
	// Never overwritten.
	if err := releaseKeyGenerate(&bytes.Buffer{}, key); err == nil {
		t.Fatal("generate overwrote a key")
	}
	if err := releaseKeyGenerate(&bytes.Buffer{}, ""); err == nil {
		t.Fatal("generate without --out")
	}

	rj := filepath.Join(dir, "release.json")
	if err := os.WriteFile(rj, []byte(rkReleaseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := releaseKeySign(&out, key, rj, "v1.0.25.3-rc1"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), seedLine) {
		t.Fatal("sign printed the private key")
	}
	sig, err := os.ReadFile(rj + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := release.VerifyReleaseJSON([]sign.PublicKey{k.Public()}, []byte(rkReleaseJSON), sig); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "", key, rj); err != nil {
		t.Fatal(err)
	}
	// Another key does not verify it.
	other := filepath.Join(dir, "other.key")
	if err := releaseKeyGenerate(&bytes.Buffer{}, other); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "", other, rj); err == nil {
		t.Fatal("verified with another key")
	}
	// A tampered release.json does not verify.
	if err := os.WriteFile(rj, []byte(strings.Replace(rkReleaseJSON, `"build": 7`, `"build": 8`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "", key, rj); err == nil {
		t.Fatal("tampered release.json verified")
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "", "", rj); err == nil {
		t.Fatal("verify without --family/--key")
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "release", key, rj); err == nil {
		t.Fatal("verify with --family and --key")
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "stable", "", rj); err == nil {
		t.Fatal("verify --family stable")
	}
}

func TestReleaseKeySignRefuses(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "release.key")
	if err := releaseKeyGenerate(&bytes.Buffer{}, key); err != nil {
		t.Fatal(err)
	}
	// Only a valid release.json is signed.
	for _, body := range []string{"", "{}", `{"schema": 1}`, "not json", strings.Replace(rkReleaseJSON, `"rc"`, `"stable"`, 1)} {
		f := filepath.Join(dir, "release.json")
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := releaseKeySign(&bytes.Buffer{}, key, f, "v1.0.25.3-rc1"); err == nil {
			t.Errorf("signed %q", body)
		}
		if _, err := os.Stat(f + ".sig"); err == nil {
			t.Fatalf("wrote a signature for %q", body)
		}
	}
	f := filepath.Join(dir, "release.json")
	if err := os.WriteFile(f, []byte(rkReleaseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeySign(&bytes.Buffer{}, "", f, "v1.0.25.3-rc1"); err == nil {
		t.Fatal("sign without --key")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(key, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := releaseKeySign(&bytes.Buffer{}, key, f, "v1.0.25.3-rc1"); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("group-readable key: %v", err)
		}
	}
	// A file that is not a key file.
	bad := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(bad, []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeySign(&bytes.Buffer{}, bad, f, "v1.0.25.3-rc1"); err == nil {
		t.Fatal("signed with a bare seed file")
	}
}

func TestReleaseKeyRegisteredHidden(t *testing.T) {
	c, _, err := rootCmd.Find([]string{"release-key", "sign"})
	if err != nil || c.Name() != "sign" {
		t.Fatalf("release-key sign not registered: %v", err)
	}
	if !releaseKeyCmd.Hidden {
		t.Fatal("release-key is not hidden")
	}
}

// The signer's path: release-unsigned.json + the signed APK -> release.json
// (same layout, APK listed with sha256 and size) -> signed.
func TestReleaseKeySignFrom(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "release.key")
	if err := releaseKeyGenerate(&bytes.Buffer{}, key); err != nil {
		t.Fatal(err)
	}
	unsigned := filepath.Join(dir, "release-unsigned.json")
	if err := os.WriteFile(unsigned, []byte(rkReleaseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	apk := filepath.Join(dir, "pqvolt-android.apk")
	if err := os.WriteFile(apk, []byte("signed apk bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "release.json")
	if err := releaseJSONFrom(unsigned, []string{apk}, out, "v1.0.25.3-rc1"); err != nil {
		t.Fatal(err)
	}
	if err := releaseKeySign(&bytes.Buffer{}, key, out, "v1.0.25.3-rc1"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	m, err := release.ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.AppAsset("android", "signed")
	if err != nil || a.Size != int64(len("signed apk bytes")) {
		t.Fatalf("%+v %v", a, err)
	}
	if err := releaseKeyVerify(&bytes.Buffer{}, "", key, out); err != nil {
		t.Fatal(err)
	}
	// Only app files, and never twice.
	bin := filepath.Join(dir, "pqvolt-linux-amd64")
	_ = os.WriteFile(bin, []byte("x"), 0o644)
	if err := releaseJSONFrom(unsigned, []string{bin}, filepath.Join(dir, "r2.json"), "v1.0.25.3-rc1"); err == nil {
		t.Fatal("added a CLI binary")
	}
	if err := releaseJSONFrom(unsigned, []string{apk, apk}, filepath.Join(dir, "r3.json"), "v1.0.25.3-rc1"); err == nil {
		t.Fatal("added the APK twice")
	}
	// The expected release is the caller's, never the file's (L1, rc1 review).
	for _, tag := range []string{"", "v1.0.25.3", "v1.0.25.3-rc2", "dev"} {
		o := filepath.Join(dir, "r4.json")
		if err := releaseJSONFrom(unsigned, []string{apk}, o, tag); err == nil {
			t.Errorf("--from built a release.json for --release %q", tag)
		}
		if _, err := os.Stat(o); err == nil {
			t.Fatalf("--release %q: wrote %s", tag, o)
		}
	}
}

// sign needs --release and signs only a release.json for that release.
func TestReleaseKeySignNeedsTheRelease(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "release.key")
	if err := releaseKeyGenerate(&bytes.Buffer{}, key); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "release.json")
	if err := os.WriteFile(f, []byte(rkReleaseJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"", "v1.0.25.3", "v1.0.25.3-rc2", "dev", "v1.0.25.3-RC1"} {
		err := releaseKeySign(&bytes.Buffer{}, key, f, tag)
		if err == nil {
			t.Errorf("signed for --release %q", tag)
		}
		if _, err := os.Stat(f + ".sig"); err == nil {
			t.Fatalf("--release %q: wrote a signature", tag)
		}
	}
	if err := releaseKeySign(&bytes.Buffer{}, key, f, ""); err == nil || !strings.Contains(err.Error(), "--release TAG is required") {
		t.Fatalf("no --release: %v", err)
	}
	if err := releaseKeySign(&bytes.Buffer{}, key, f, "v1.0.25.3-rc1"); err != nil {
		t.Fatal(err)
	}
}
