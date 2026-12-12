package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// rc2 blocker (PC full test, finding 3): an explicit key-source flag on
// join/init/machine init (--pkcs11, --privkey) whose enrolment fails must exit
// non-zero with nothing created: no machine-info, no software private key, no
// vault. These drive the real cobra commands, so a fall-through to the
// software "First-time Machine Setup" anywhere on the path would show up as
// files in the home or the working directory.

// runCLIArgs runs the root command with args and restores every flag the run
// may have set (cobra keeps flag values between Execute calls).
func runCLIArgs(t *testing.T, args ...string) error {
	t.Helper()
	_, err := runCLIArgsOut(t, args...)
	return err
}

// runCLIArgsOut is runCLIArgs returning the command's output too.
func runCLIArgsOut(t *testing.T, args ...string) (string, error) {
	t.Helper()
	t.Cleanup(func() {
		var reset func(c *cobra.Command)
		reset = func(c *cobra.Command) {
			for _, fs := range []*pflag.FlagSet{c.Flags(), c.PersistentFlags()} {
				fs.VisitAll(func(f *pflag.Flag) {
					if f.Changed {
						_ = f.Value.Set(f.DefValue)
						f.Changed = false
					}
				})
			}
			for _, s := range c.Commands() {
				reset(s)
			}
		}
		reset(rootCmd)
		rootCmd.SetArgs(nil)
		rootCmd.SilenceErrors, rootCmd.SilenceUsage = false, false
	})
	rootCmd.SilenceErrors, rootCmd.SilenceUsage = true, true
	rootCmd.SetArgs(args)
	return captureStdout(func() error { return rootCmd.Execute() })
}

// assertNothingCreated fails when the home or the working directory holds
// anything after a failed command.
func assertNothingCreated(t *testing.T, home, work string) {
	t.Helper()
	for _, dir := range []string{home, work} {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && p != dir {
				t.Errorf("created after a failed explicit key-source command: %s", p)
			}
			return nil
		})
	}
}

// explicitKeySourceHome gives the test an empty home and working directory
// and a PIN in the environment (pin mode env never prompts).
func explicitKeySourceHome(t *testing.T) (home, work string) {
	home, work = t.TempDir(), t.TempDir()
	testhome.Set(t, home)
	t.Chdir(work)
	t.Setenv("NVOLT_PKCS11_PIN", "1234")
	t.Setenv("NVOLT_PKCS11_MODULE", "")
	// Answer any prompt (the software setup's machine-name question) with
	// Enter, as a user would, so a fall-through would really create files.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("\n\n\n\n")
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig; _ = r.Close() })
	return home, work
}

func TestExplicitKeySourceFailureCreatesNothing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-module.so")
	uri := "pkcs11:token=nvolt;id=%18;type=private"
	for _, c := range []struct {
		name string
		args []string
	}{
		{"join --pkcs11 global", []string{"join", "--pkcs11", "--pkcs11-module", missing, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env", "vanlid/nvolt-test-vault"}},
		{"join --pkcs11 local", []string{"join", "--pkcs11", "--pkcs11-module", missing, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}},
		{"init --pkcs11", []string{"init", "--pkcs11", "--pkcs11-module", missing, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}},
		{"machine init --pkcs11", []string{"machine", "init", "--pkcs11", "--pkcs11-module", missing, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}},
		{"machine init --privkey", []string{"machine", "init", "--privkey", filepath.Join(t.TempDir(), "no-such-key")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, work := explicitKeySourceHome(t)
			if err := runCLIArgs(t, c.args...); err == nil {
				t.Fatal("succeeded although the key source does not exist")
			}
			assertNothingCreated(t, home, work)
		})
	}
}
