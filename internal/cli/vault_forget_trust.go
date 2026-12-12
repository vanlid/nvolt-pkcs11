package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/spf13/cobra"
)

var vaultForgetTrustYes bool

var vaultForgetTrustCmd = &cobra.Command{
	Use:   "forget-trust",
	Short: "Forget the vault ID this machine pinned for this vault (signed vaults)",
	Long: `Forget what this machine remembers about the signed vault at this location:
its pinned vault ID, the machine keys it accepted, the removals it saw and
the environment key chains (~/.nvolt/trust/).

A location pinned to a vault ID refuses any other vault there forever (a
different genesis, or one without genesis). Use this only when the vault
was deliberately deleted and re-created at the same remote: it shows the
pinned ID and the vault's current ID and asks. The next command then asks
to trust the vault as on a first contact: compare its vault ID with
'pqvolt vault show' on a machine you trust.

Examples:
  pqvolt vault forget-trust`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultForgetTrust(vaultForgetTrustYes)
	},
}

// runVaultForgetTrust is `vault forget-trust`: shows the pinned and the
// current vault ID and removes this location's trust file after a yes.
func runVaultForgetTrust(yes bool) error {
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	if vault.IsGlobalMode(vaultPath) {
		if err := git.SafePull(vault.GetRepoPathFromVault(vaultPath)); err != nil {
			ui.Warning("%s", fmt.Sprintf("Could not pull, showing the local copy: %v", firstLine(err.Error())))
		}
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		ui.Warning("%s", firstLine(err.Error()))
	}
	tr, tp, err := loadTrust(vaultPath)
	if err != nil {
		return err
	}
	if tr.Pinned() == "" {
		ui.Info("This machine has not pinned a vault ID for this vault; nothing to forget")
		return nil
	}
	fmt.Printf("Pinned vault ID:  %s  (%s)\n", sign.ShortVaultID(tr.Pinned()), tr.Pinned())
	current := currentVaultID(vaultPath)
	switch {
	case current == "":
		fmt.Println("Current vault:    no genesis (unsigned, or its genesis is missing)")
	case current == tr.Pinned():
		fmt.Printf("Current vault ID: %s  (the same vault: nothing was re-created)\n", sign.ShortVaultID(current))
	default:
		fmt.Printf("Current vault ID: %s  (%s)\n", sign.ShortVaultID(current), current)
	}
	if !yes && !askYesNo("Forget the pinned vault ID and everything this machine remembers about this vault? [y/N]: ") {
		ui.Warning("Aborted")
		return errAborted("trust kept")
	}
	if err := os.Remove(tp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// a pin still under an older location key of this vault (not moved
	// because the vault shows no genesis) goes too
	if _, legacy, err := vaultLocations(vaultPath); err == nil {
		for _, l := range legacy {
			lp, err := vault.TrustPath(l)
			if err != nil {
				continue
			}
			if ls, err := trust.Load(lp); err == nil && ls.Pinned() == tr.Pinned() {
				if err := os.Remove(lp); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	}
	ui.Success("Forgotten. The next command shows the vault ID and asks before trusting it.")
	return nil
}

// currentVaultID is the vault ID of vaultPath's genesis ("" without one).
func currentVaultID(vaultPath string) string {
	cv := coreVaultFor(vaultPath, signedProject(vaultPath, ""))
	if !vaultops.IsSigned(cv) {
		return ""
	}
	_, err := vaultops.OpenSigned(cv, trust.New(""))
	var np *vaultops.NotPinnedError
	if errors.As(err, &np) {
		return np.VaultID
	}
	return ""
}

func init() {
	vaultForgetTrustCmd.Flags().BoolVar(&vaultForgetTrustYes, "yes", false, "Forget without asking")
	vaultCmd.AddCommand(vaultForgetTrustCmd)
}
