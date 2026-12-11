package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/spf13/cobra"
)

// selfUpdateExitAvailable is the exit code of `self-update --check` when an
// update is available (0: up to date, 1: error).
const selfUpdateExitAvailable = 10

type selfUpdateOptions struct {
	current string // this binary's version
	channel string // --channel ("" = this binary's own channel)
	check   bool
	source  selfupdate.Source
	exe     string // the binary to replace ("" = the running one)
}

var (
	selfUpdateCheck   bool
	selfUpdateChannel string
	// osExit is replaced in tests.
	selfUpdateExit = os.Exit
)

var selfUpdateCmd = &cobra.Command{
	Use:   "self-update",
	Short: "Update pqvolt to the newest release of its channel (GitHub releases)",
	Long: `Update this pqvolt binary from the GitHub releases of pqvolt/pqvolt.

Each release publishes release.json (version, channel, and the sha256 of every
file). self-update picks the newest release this binary may move to, downloads
the build of the same platform and variant (plain, no-pkcs11-static,
tpm-static), checks its sha256 against release.json and replaces the binary in
place. It only runs when you run it: there is no background check.

Channels: stable, rc (release candidates), dev. stable and rc are one family
(stable + "include release candidates"); dev is its own family.
  stable  -> newer stable releases
  rc      -> newer release candidates, or the matching (or a newer) stable
  dev     -> newer dev builds only
Never across families, never a downgrade. The default channel is the one of
this binary's version; --channel rc on a stable binary includes release
candidates, --channel stable on an rc binary waits for the stable release.

--check prints what would be pulled and exits 0 when up to date, 10 when an
update is available, 1 on an error. Nothing is downloaded but release.json.

The install directory must be writable (e.g. /usr/local/bin needs sudo). On
Windows the running pqvolt.exe is renamed to pqvolt.exe.old (removed on the
next update). Provenance: see 'Updating' in the README; the GitHub build
attestation of the new binary can be checked with
  gh attestation verify <file> --repo pqvolt/pqvolt`,
	Example: `  pqvolt self-update --check
  pqvolt self-update
  pqvolt self-update --channel rc`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		code, err := runSelfUpdate(ctx, cmd.OutOrStdout(), selfUpdateOptions{
			current: version,
			channel: selfUpdateChannel,
			check:   selfUpdateCheck,
			source:  selfupdate.NewGitHub(),
		})
		if err != nil {
			return err
		}
		if code != 0 {
			selfUpdateExit(code)
		}
		return nil
	},
}

func runSelfUpdate(ctx context.Context, out io.Writer, o selfUpdateOptions) (int, error) {
	cur, err := selfupdate.ParseVersion(o.current)
	if err != nil {
		return 1, fmt.Errorf("this pqvolt is a local build (version %q), not a release; self-update only updates release binaries (install one with install.sh)", o.current)
	}
	follow, err := selfupdate.FollowChannel(cur, o.channel)
	if err != nil {
		return 1, err
	}
	exe := o.exe
	if exe == "" {
		if exe, err = selfupdate.Executable(); err != nil {
			return 1, fmt.Errorf("cannot find the running binary: %w", err)
		}
	}
	u := &selfupdate.Updater{
		Source:   o.source,
		Current:  cur,
		Follow:   follow,
		Platform: selfupdate.Platform(),
		Variant:  selfupdate.BuildVariant(),
	}
	fmt.Fprintf(out, "This pqvolt: %s (%s family, channel %s), %s %s build, %s\n",
		cur, cur.Family(), follow, u.Platform, u.Variant, exe)
	plan, err := u.Check(ctx)
	if err != nil {
		return 1, err
	}
	for _, s := range plan.Skipped {
		fmt.Fprintf(out, "Skipped %s\n", s)
	}
	if !plan.UpdateAvailable() {
		if len(plan.Skipped) > 0 {
			fmt.Fprintf(out, "No update this pqvolt can pull (channel %s): the newer releases above were skipped. Update by hand with install.sh.\n", follow)
		} else {
			fmt.Fprintf(out, "pqvolt is up to date (channel %s).\n", follow)
		}
		return 0, nil
	}
	fmt.Fprintf(out, "Update available: %s (%s)\n", plan.Manifest.Version, plan.Manifest.Channel)
	fmt.Fprintf(out, "  file    %s\n  sha256  %s\n", plan.Asset.Name, plan.Asset.SHA256)
	if plan.Release.HTMLURL != "" {
		fmt.Fprintf(out, "  release %s\n", plan.Release.HTMLURL)
	}
	if o.check {
		return selfUpdateExitAvailable, nil
	}
	selfupdate.CleanupOld(exe)
	if err := selfupdate.Apply(ctx, o.source, plan, exe); err != nil {
		if errors.Is(err, selfupdate.ErrNotWritable) {
			return 1, err
		}
		return 1, fmt.Errorf("self-update: %w", err)
	}
	fmt.Fprintf(out, "Updated pqvolt %s -> %s (%s, sha256 checked against release.json).\n", cur, plan.Manifest.Version, exe)
	return 0, nil
}

func init() {
	selfUpdateCmd.Flags().BoolVar(&selfUpdateCheck, "check", false, "Only print what would be pulled; exit 0 = up to date, 10 = update available")
	selfUpdateCmd.Flags().StringVar(&selfUpdateChannel, "channel", "", "Channel to follow: stable, rc or dev (default: this binary's own; never across families)")
	rootCmd.AddCommand(selfUpdateCmd)
}
