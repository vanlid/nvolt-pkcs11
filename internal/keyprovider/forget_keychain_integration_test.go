//go:build darwin && integration

package keyprovider

// rc2 item 26, live: machine forget's keychain deletion against the real
// security(1) tool, on a THROWAWAY keychain file in t.TempDir() (service
// nvolt-pq-test). The user's keychain search list is saved before the
// keychain is created and put back right after (create-keychain adds to it),
// and the login keychain is never opened. Run:
//
//	go test -tags integration -run TestKeychainForgetThrowaway ./internal/keyprovider/

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

func TestKeychainForgetThrowaway(t *testing.T) {
	list, err := exec.Command(securityTool, "list-keychains", "-d", "user").Output()
	if err != nil {
		t.Fatalf("list-keychains: %v", err)
	}
	var saved []string
	for _, l := range strings.Split(string(list), "\n") {
		if l = strings.Trim(strings.TrimSpace(l), `"`); l != "" {
			saved = append(saved, l)
		}
	}
	if len(saved) == 0 {
		t.Skip("empty user keychain search list; not touching it")
	}
	restore := func() {
		args := append([]string{"list-keychains", "-d", "user", "-s"}, saved...)
		if out, err := exec.Command(securityTool, args...).CombinedOutput(); err != nil {
			t.Errorf("restore keychain search list: %v\n%s", err, out)
		}
	}
	kc := filepath.Join(t.TempDir(), "forget-test.keychain-db")
	out, err := exec.Command(securityTool, "create-keychain", "-p", "throwaway", kc).CombinedOutput()
	restore()
	if err != nil {
		t.Fatalf("create-keychain: %v\n%s", err, out)
	}
	if out, err := exec.Command(securityTool, "unlock-keychain", "-p", "throwaway", kc).CombinedOutput(); err != nil {
		t.Fatalf("unlock-keychain: %v\n%s", err, out)
	}

	k := &keychainSealer{service: "nvolt-pq-test", account: "m-forget-test", keychain: kc, security: securityTool}
	if _, err := seal.SealSeed(k, testSeed()); err != nil {
		t.Fatalf("seal into the throwaway keychain: %v", err)
	}
	if ok, err := k.exists(); err != nil || !ok {
		t.Fatalf("exists after seal = %v, %v", ok, err)
	}
	if err := k.deleteChecked(); err != nil {
		t.Fatalf("deleteChecked: %v", err)
	}
	if ok, err := k.exists(); err != nil || ok {
		t.Fatalf("item still there: %v, %v", ok, err)
	}
	if out, err := exec.Command(securityTool, "find-generic-password", "-s", "nvolt-pq-test", "-a", "m-forget-test", kc).CombinedOutput(); err == nil {
		t.Fatalf("security still finds the item:\n%s", out)
	}
}
