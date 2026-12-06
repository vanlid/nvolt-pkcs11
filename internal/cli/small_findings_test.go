package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/ui"
)

// A "%" in the user's command is printed as is (rc2 PC finding a).
func TestInfoKeepsPercentInCommand(t *testing.T) {
	var buf bytes.Buffer
	ui.SetOutput(&buf)
	t.Cleanup(func() { ui.SetOutput(os.Stdout) })
	announceRunning([]string{"cmd", "/c", "echo", "%GREETING%", "100%"})
	if got := buf.String(); !strings.Contains(got, "Running: ") || !strings.Contains(got, "cmd /c echo %GREETING% 100%") || strings.Contains(got, "MISSING") {
		t.Fatalf("got %q", got)
	}
}
