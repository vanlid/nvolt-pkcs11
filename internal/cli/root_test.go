package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRootCommand(t *testing.T) {
	// Test that root command can be executed
	err := rootCmd.Execute()
	// Should not error when just printing help
	if err != nil {
		t.Errorf("Root command returned error: %v", err)
	}
}

func TestCommandsRegistered(t *testing.T) {
	commands := []string{"init", "push", "pull", "run", "machine", "vault", "sync"}

	for _, cmdName := range commands {
		cmd, _, err := rootCmd.Find([]string{cmdName})
		if err != nil {
			t.Errorf("Command %s not found: %v", cmdName, err)
			continue
		}
		if cmd == nil {
			t.Errorf("Command %s is nil", cmdName)
			continue
		}
		// cmd.Use may include args like "run [command]", so just check it starts with the name
		if len(cmd.Use) < len(cmdName) || cmd.Use[:len(cmdName)] != cmdName {
			t.Errorf("Expected command to start with %s, got %s", cmdName, cmd.Use)
		}
	}
}

func TestRootIsPqvolt(t *testing.T) {
	if rootCmd.Use != "pqvolt" {
		t.Errorf("root Use = %q, want pqvolt", rootCmd.Use)
	}
	if !strings.HasPrefix(rootCmd.Short, "pqvolt") {
		t.Errorf("root Short = %q, want it to start with pqvolt", rootCmd.Short)
	}
	if !strings.Contains(rootCmd.Long, "nvolt") {
		t.Error("root Long should say that the nvolt command name still works")
	}
}

// TestHelpExamplesSayPqvolt: every command's examples/help use the new name.
func TestHelpExamplesSayPqvolt(t *testing.T) {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, line := range strings.Split(c.Long+"\n"+c.Example, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "nvolt ") {
				t.Errorf("%s: help line still starts with nvolt: %q", c.CommandPath(), line)
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(rootCmd)
}

func TestExecuteAppliesPQVOLTAliases(t *testing.T) {
	t.Setenv("NVOLT_TPM_CAPS", "")
	t.Setenv("PQVOLT_TPM_CAPS", "7")
	rootCmd.SetArgs([]string{"--help"})
	defer rootCmd.SetArgs(nil)
	if err := Execute(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("NVOLT_TPM_CAPS"); got != "7" {
		t.Errorf("NVOLT_TPM_CAPS = %q after Execute, want the PQVOLT_TPM_CAPS value", got)
	}
}
