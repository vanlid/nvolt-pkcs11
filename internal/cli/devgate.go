package cli

import (
	"fmt"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/spf13/cobra"
)

// Dev-only commands are gated at run time by the install name (build once,
// promote, 2026-12-11: rc and stable releases are the dev build's bytes, so
// no build tag can tell them apart). A binary is a dev install when its
// resolved path is named pqvolt-dev (install.sh with PQVOLT_TAG=dev).

// isDevInstall reports whether a binary at exe is a dev install.
func isDevInstall(exe string) bool {
	f, err := selfupdate.FamilyOf(exe)
	return err == nil && f == release.FamilyDev
}

// runningDevInstall reports whether this process is a dev install.
func runningDevInstall() bool {
	exe, err := selfupdate.Executable()
	return err == nil && isDevInstall(exe)
}

func errDevOnly(cmd *cobra.Command) error {
	return fmt.Errorf("'%s' is only available in dev builds installed as %s", cmd.CommandPath(), selfupdate.NameDev)
}
