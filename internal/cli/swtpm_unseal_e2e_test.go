//go:build linux && (pkcs11 || tpm_static)

package cli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// TestSwtpmCLISealerTwoProcesses is the regression test for the rc2 blocker
// "Linux TPM sealer across processes" (ledger: docs/superpowers/notes/
// 2026-12-rulings-and-ledger.md). The PC's repro, each step its own process:
// pkcs11 generate, machine init --pkcs11, init, push, run, machine upgrade
// --sealer tpm (the sealing AES key is made and the seed sealed in that
// process), then run in FRESH processes (the token is reopened, the PIN
// unseals the token key again and the sealing key must still decode).
//
// On the Hyper-V vTPM the second process could not see the sealing key: the
// module's C_Login unsealed the token key with the response encrypted by the
// authorizing policy session, whose encryption key (sessionKey || authValue,
// for an object with userWithAuth clear) that TPM computes differently from
// wolfTPM, so every process got a different, wrong token key and the AES key
// failed to decode (wolfPKCS11 then hides it). swtpm/libtpms agrees with
// wolfTPM, so the e2e flow alone passes here with or without the fix. The
// test therefore also records every TPM command through a proxy between the
// module and swtpm (wolfTPM's swtpm interface honours TPM2_SWTPM_PORT) and
// checks the property the fix establishes: each TPM2_Unseal is authorized by
// a session that does not encrypt the response, and the response is
// encrypted by a separate, non-authorizing HMAC session (whose key is
// sessionKey alone on every TPM).
func TestSwtpmCLISealerTwoProcesses(t *testing.T) {
	mod, pin := hsmtest.Swtpm(t)
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "nvolt")
	build := exec.Command("go", "build", "-tags", swtpmCLITags, "-o", bin, "./cmd/nvolt")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build -tags %q: %v\n%s", swtpmCLITags, err, out)
	}

	upstream := net.JoinHostPort(envOr("TPM2_SWTPM_HOST", "127.0.0.1"), envOr("TPM2_SWTPM_PORT", "2321"))
	proxy := startTPMRecorder(t, upstream)

	store, err := os.MkdirTemp("/tmp", "nvt-2p")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(store) })
	home := filepath.Join(tmp, "home")
	vaultDir := filepath.Join(tmp, "project")
	for _, d := range []string{home, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "WOLFPKCS11_TOKEN_PATH=") && !strings.HasPrefix(e, "NVOLT_CONFIG=") &&
			!strings.HasPrefix(e, "TPM2_SWTPM_HOST=") && !strings.HasPrefix(e, "TPM2_SWTPM_PORT=") {
			env = append(env, e)
		}
	}
	env = append(env, "HOME="+home, "NVOLT_CONFIG="+filepath.Join(home, ".nvolt"),
		"WOLFPKCS11_TOKEN_PATH="+store, "NVOLT_PKCS11_PIN="+pin, "NO_COLOR=1",
		"TPM2_SWTPM_HOST=127.0.0.1", "TPM2_SWTPM_PORT="+proxy.port)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		t.Logf("$ nvolt %s\n%s", strings.Join(args, " "), out)
		if err != nil {
			t.Fatalf("nvolt %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}

	token := swtpmCLIToken(t, bin, env, vaultDir, mod)
	uri := "pkcs11:token=" + token + ";id=%01;type=private"
	run("pkcs11", "generate", "--pkcs11-module", mod, "--token", token, "--pkcs11-pin-mode", "env")
	run("machine", "init", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env")
	run("init", "--unsigned")
	run("push", "-k", "TWO_PROC=ok")
	if out := run("run", "-c", `printf 'got:%s\n' "$TWO_PROC"`); !strings.Contains(out, "got:ok") {
		t.Fatalf("classical run did not see the secret:\n%s", out)
	}
	upgradeFrom := proxy.mark()
	if out := run("machine", "upgrade", "--sealer", "tpm"); !strings.Contains(out, "(sealer tpm)") {
		t.Fatalf("upgrade did not use the tpm sealer:\n%s", out)
	}
	runFrom := proxy.mark()
	// Fresh processes: reopen the token, unseal the token key, find and use
	// the sealing key made by the upgrade process.
	for i := 0; i < 2; i++ {
		if out := run("run", "-c", `printf 'got:%s\n' "$TWO_PROC"`); !strings.Contains(out, "got:ok") {
			t.Fatalf("run %d after the upgrade did not see the secret:\n%s", i+1, out)
		}
	}

	unseals := proxy.unseals()
	var inUpgrade, inRuns int
	for _, u := range unseals {
		if u.seq >= upgradeFrom && u.seq < runFrom {
			inUpgrade++
		}
		if u.seq >= runFrom {
			inRuns++
		}
		if err := u.check(); err != nil {
			t.Errorf("TPM2_Unseal #%d (connection %d): %v", u.seq, u.conn, err)
		}
	}
	if inUpgrade == 0 || inRuns < 2 {
		t.Fatalf("expected TPM2_Unseal (C_Login) in the upgrade process and in each later run, saw %d and %d (all: %d)",
			inUpgrade, inRuns, len(unseals))
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

const (
	swtpmSendCommand = 8  // mssim TPM_SEND_COMMAND
	swtpmSessionEnd  = 20 // mssim TPM_SESSION_END
	tpmCCUnseal      = 0x0000015E
	tpmSTSessions    = 0x8002
	tpmaSessEncrypt  = 0x40
	tpmHTHMACSession = 0x02
)

type tpmSession struct {
	handle uint32
	attrs  byte
}

type recordedUnseal struct {
	seq, conn int
	sessions  []tpmSession
}

// check: the authorizing session (index 0) does not encrypt the response,
// and a later, non-authorizing HMAC session does.
func (u recordedUnseal) check() error {
	if len(u.sessions) == 0 {
		return errors.New("no sessions")
	}
	if u.sessions[0].attrs&tpmaSessEncrypt != 0 {
		return fmt.Errorf("the authorizing session 0x%08x encrypts the response (attributes 0x%02x): "+
			"its key includes the PIN, which TPMs compute differently (the Hyper-V vTPM wrong-token-key bug)",
			u.sessions[0].handle, u.sessions[0].attrs)
	}
	for _, s := range u.sessions[1:] {
		if s.handle>>24 == tpmHTHMACSession && s.attrs&tpmaSessEncrypt != 0 {
			return nil
		}
	}
	return fmt.Errorf("the unsealed token key is not response-encrypted by a separate HMAC session (sessions %+v)", u.sessions)
}

type tpmRecorder struct {
	port string
	mu   sync.Mutex
	seq  int
	conn int
	uns  []recordedUnseal
}

func (r *tpmRecorder) mark() int { r.mu.Lock(); defer r.mu.Unlock(); return r.seq }

func (r *tpmRecorder) unseals() []recordedUnseal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedUnseal(nil), r.uns...)
}

// startTPMRecorder listens on a loopback port and relays the mssim protocol
// wolfTPM's swtpm interface speaks (TPM_SEND_COMMAND, locality, size,
// command -> size, response, ack) to upstream, recording the session area of
// every TPM2_Unseal.
func startTPMRecorder(t *testing.T, upstream string) *tpmRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	r := &tpmRecorder{port: port}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conn++
			id := r.conn
			r.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				u, err := net.Dial("tcp", upstream)
				if err != nil {
					t.Errorf("tpm recorder: dial %s: %v", upstream, err)
					return
				}
				defer u.Close()
				if err := r.relay(id, c, u); err != nil && !errors.Is(err, io.EOF) {
					t.Errorf("tpm recorder: connection %d: %v", id, err)
				}
			}()
		}
	}()
	return r
}

func (r *tpmRecorder) relay(id int, c, u net.Conn) error {
	for {
		var code [4]byte
		if _, err := io.ReadFull(c, code[:]); err != nil {
			return io.EOF // client closed
		}
		if _, err := u.Write(code[:]); err != nil {
			return err
		}
		switch binary.BigEndian.Uint32(code[:]) {
		case swtpmSendCommand:
		case swtpmSessionEnd:
			return io.EOF
		default:
			return fmt.Errorf("unexpected mssim code %d", binary.BigEndian.Uint32(code[:]))
		}
		var hdr [5]byte // locality, size
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return err
		}
		cmd := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
		if _, err := io.ReadFull(c, cmd); err != nil {
			return err
		}
		r.record(id, cmd)
		if _, err := u.Write(append(hdr[:], cmd...)); err != nil {
			return err
		}
		var sz [4]byte
		if _, err := io.ReadFull(u, sz[:]); err != nil {
			return err
		}
		rsp := make([]byte, int(binary.BigEndian.Uint32(sz[:]))+4) // response + ack
		if _, err := io.ReadFull(u, rsp); err != nil {
			return err
		}
		if _, err := c.Write(append(sz[:], rsp...)); err != nil {
			return err
		}
	}
}

func (r *tpmRecorder) record(id int, cmd []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	if len(cmd) < 10 || binary.BigEndian.Uint32(cmd[6:10]) != tpmCCUnseal {
		return
	}
	u := recordedUnseal{seq: r.seq, conn: id}
	if binary.BigEndian.Uint16(cmd[0:2]) == tpmSTSessions && len(cmd) >= 18 {
		// header(10) | itemHandle(4) | authorizationSize(4) | sessions
		p := cmd[18:]
		if n := int(binary.BigEndian.Uint32(cmd[14:18])); n <= len(p) {
			p = p[:n]
		}
		for len(p) >= 4+2 {
			s := tpmSession{handle: binary.BigEndian.Uint32(p)}
			p = p[4:]
			nonce := int(binary.BigEndian.Uint16(p))
			if len(p) < 2+nonce+1+2 {
				break
			}
			p = p[2+nonce:]
			s.attrs = p[0]
			p = p[1:]
			hm := int(binary.BigEndian.Uint16(p))
			if len(p) < 2+hm {
				break
			}
			p = p[2+hm:]
			u.sessions = append(u.sessions, s)
		}
	}
	r.uns = append(r.uns, u)
}
