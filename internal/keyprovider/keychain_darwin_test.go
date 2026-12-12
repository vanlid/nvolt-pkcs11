//go:build darwin

package keyprovider

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/pkg/core/seal"
)

// fakeSecurity is a stand-in for /usr/bin/security. It logs its argv (one
// line per call) and stdin, keeps the "keychain item" in a file, and behaves
// per $FAKE_MODE: ok | locked36 | locked25308 | dupdiff.
const fakeSecurity = `#!/bin/sh
dir=$(dirname "$0")
echo "$@" >> "$dir/argv.log"
mode=$FAKE_MODE
case "$1" in
-i)
  line=$(cat)
  echo "$line" >> "$dir/stdin.log"
  case "$mode" in
  locked36) echo "security: SecKeychainItemCreateFromContent: User interaction is not allowed." >&2; exit 36;;
  locked25308) echo "add-generic-password: returned -25308" >&2; exit 1;;
  dupdiff) echo "security: The specified item already exists in the keychain." >&2; echo "add-generic-password: returned -25299" >&2; exit 45;;
  esac
  pw=$(echo "$line" | sed -E 's/.*-w "([^"]*)".*/\1/')
  if [ -f "$dir/item" ]; then echo "add-generic-password: returned -25299" >&2; exit 45; fi
  printf '%s' "$pw" > "$dir/item"
  exit 0;;
find-generic-password)
  case "$mode" in
  locked36) echo "security: SecKeychainSearchCopyNext: User interaction is not allowed." >&2; exit 36;;
  dupdiff) echo "00ff"; exit 0;;
  esac
  if [ -f "$dir/item" ]; then cat "$dir/item"; echo; exit 0; fi
  echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2; exit 44;;
delete-generic-password)
  if [ -f "$dir/item" ]; then rm "$dir/item"; echo "password has been deleted."; exit 0; fi
  echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2; exit 44;;
esac
exit 2
`

func newFakeKeychain(t *testing.T, mode string) (*keychainSealer, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "security")
	if err := os.WriteFile(bin, []byte(fakeSecurity), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_MODE", mode)
	kc := filepath.Join(dir, "login.keychain-db")
	if err := os.WriteFile(kc, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return &keychainSealer{service: "nvolt-pq-test", account: "m-test-abc", keychain: kc, security: bin}, dir
}

func testSeed() []byte {
	s := make([]byte, 64)
	for i := range s {
		s[i] = byte(i * 7)
	}
	return s
}

func TestKeychainSealerFakeRoundTrip(t *testing.T) {
	k, dir := newFakeKeychain(t, "ok")
	seed := testSeed()
	blob, err := seal.SealSeed(k, seed)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(blob, []byte(hex.EncodeToString(seed))) || bytes.Contains(blob, seed) {
		t.Fatal("sealed payload must not contain the seed")
	}
	got, err := seal.UnsealSeed(k, blob)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("unseal: %v", err)
	}
	// Secret never in argv; only on stdin.
	argv, _ := os.ReadFile(filepath.Join(dir, "argv.log"))
	if strings.Contains(string(argv), hex.EncodeToString(seed)) {
		t.Fatalf("hex seed passed in argv:\n%s", argv)
	}
	stdin, _ := os.ReadFile(filepath.Join(dir, "stdin.log"))
	if !strings.Contains(string(stdin), hex.EncodeToString(seed)) {
		t.Fatalf("hex seed not sent on stdin:\n%s", stdin)
	}
	for _, want := range []string{`-s "nvolt-pq-test"`, `-a "m-test-abc"`, `"` + k.keychain + `"`} {
		if !strings.Contains(string(stdin), want) {
			t.Errorf("add command lacks %s: %s", want, stdin)
		}
	}
	if !strings.Contains(string(argv), k.keychain) {
		t.Errorf("find must address the keychain by path:\n%s", argv)
	}

	// Sealing the same seed again is idempotent (item already holds it).
	if _, err := seal.SealSeed(k, seed); err != nil {
		t.Fatalf("re-seal same seed: %v", err)
	}
	// A blob for another account is refused.
	other := *k
	other.account = "someone-else"
	if _, err := seal.UnsealSeed(&other, blob); err == nil {
		t.Fatal("blob of another machine accepted")
	}
	if err := k.Delete(); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := k.Delete(); err != nil {
		t.Fatalf("delete of a missing item must be a no-op: %v", err)
	}
	if _, err := seal.UnsealSeed(k, blob); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unseal after delete: %v", err)
	}
}

// Review focus 5: a locked keychain gives the exact message and no state.
func TestKeychainSealerLocked(t *testing.T) {
	for _, mode := range []string{"locked36", "locked25308"} {
		t.Run(mode, func(t *testing.T) {
			k, dir := newFakeKeychain(t, mode)
			_, err := seal.SealSeed(k, testSeed())
			if !errors.Is(err, ErrKeychainLocked) {
				t.Fatalf("want ErrKeychainLocked, got %v", err)
			}
			if err.Error() != ErrKeychainLocked.Error() {
				t.Fatalf("message %q, want exactly %q", err, ErrKeychainLocked)
			}
			if _, err := os.Stat(filepath.Join(dir, "item")); !os.IsNotExist(err) {
				t.Fatal("locked keychain: item written")
			}
		})
	}
	k, _ := newFakeKeychain(t, "locked36")
	payload := []byte(`{"v":1}`)
	if _, err := k.Unseal(payload); err == nil {
		t.Fatal("unseal of a bad payload must fail")
	}
	if _, err := k.read(); !errors.Is(err, ErrKeychainLocked) {
		t.Fatalf("read on locked keychain: %v", err)
	}
}

// An existing item with a different seed is never overwritten (it may be the
// only copy of a seed that v2 wraps still need).
func TestKeychainSealerRefusesOverwrite(t *testing.T) {
	k, _ := newFakeKeychain(t, "dupdiff")
	_, err := seal.SealSeed(k, testSeed())
	if err == nil || !strings.Contains(err.Error(), "already holds a different") {
		t.Fatalf("want refusal, got %v", err)
	}
	if strings.Contains(err.Error(), hex.EncodeToString(testSeed())) {
		t.Fatal("error leaks the seed")
	}
}

func TestKeychainSealerRejectsUnsafeAccount(t *testing.T) {
	for _, acct := range []string{`a"b`, "a\nb", `a\b`, ""} {
		if _, err := newKeychainSealerFor("nvolt-pq", acct); err == nil {
			t.Errorf("account %q accepted", acct)
		}
	}
}

// R5: the login keychain is addressed by path from the real user's home,
// not $HOME (temp-HOME runs still use the real login keychain).
func TestLoginKeychainPathIgnoresHOME(t *testing.T) {
	testhome.Set(t, t.TempDir())
	p, err := loginKeychainPath()
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(p, os.Getenv("HOME")) || !strings.HasSuffix(p, "/Library/Keychains/login.keychain-db") {
		t.Fatalf("login keychain path %s", p)
	}
}
