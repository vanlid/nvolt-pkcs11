package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/spf13/cobra"
)

// selfUpdateExitAvailable is the exit code of `self-update --check` when an
// update is available (0: up to date, 1: error).
const selfUpdateExitAvailable = 10

// selfUpdateConfigFile holds this machine's channel setting (in the pqvolt
// home, ~/.nvolt or NVOLT_CONFIG).
const selfUpdateConfigFile = "self-update.json"

type selfUpdateOptions struct {
	base, build, commit string // this binary's stamps (root.go)
	channel             string // --channel: set the machine's channel first ("" = keep)
	check               bool
	source              selfupdate.Source
	keys                []sign.PublicKey // trusted signing keys (nil = the family's compiled-in ones)
	exe                 string           // the binary to replace ("" = the running one)
	home                string           // the pqvolt home ("" = vault.GetHomePaths)
	platform, variant   string           // the binary to pull ("" = this binary's; tests)
}

var (
	selfUpdateCheck   bool
	selfUpdateChannel string
	// selfUpdateExit is replaced in tests.
	selfUpdateExit = os.Exit
	// selfUpdateAsRoot reports whether pqvolt runs as root (Unix; replaced
	// in tests). Windows: Geteuid is -1.
	selfUpdateAsRoot = func() bool { return os.Geteuid() == 0 }
)

var selfUpdateCmd = &cobra.Command{
	Use:   "self-update",
	Short: "Update pqvolt to the newest build of its channel (GitHub releases)",
	Long: `Update this pqvolt binary from the GitHub releases of pqvolt/pqvolt.

pqvolt is built once, on the develop branch; release candidates and stable
releases publish those same bytes. So a binary knows its build, shown as
v<base> (build <N>, g<commit>), not a channel. What it follows comes from:
  - its install name: pqvolt (and the nvolt alias) follows releases,
    pqvolt-dev follows the dev builds; the two never mix;
  - for pqvolt, this machine's channel setting: stable (the default) or rc
    (release candidates and stable releases). Set it with --channel; it is
    saved for this machine.
self-update moves only to a higher build: never a downgrade, and the same
build (an rc promoted to stable) is up to date.

Every release publishes release.json (its build and the sha256 of every
file) and release.json.sig, a hybrid signature (Ed25519 + ML-DSA-65, both
must verify) by pqvolt's release key, which lives on the maintainer's
signing machine, not on GitHub. The public keys are compiled into pqvolt
(pqvolt-dev trusts only the dev key that signs the dev builds). self-update
verifies the signature before it reads release.json, then that release.json
is for that release, then the downloaded binary's sha256, and replaces the
binary in place. Releases are read newest first: a bad signature on the
newest release stops the update (nothing older is tried); an older release
with a bad signature, below one that verified, is only listed as skipped. A
release without release.json yet (not signed yet) is skipped. It only runs
when you run it: there is no background check.

--check prints what would be pulled and exits 0 when up to date, 10 when an
update is available, 1 on an error. It downloads only release.json and
release.json.sig files.

It replaces what the release installed next to the binary and nothing
else: on macOS pqvolt-se (the Secure Enclave helper) when it is there; on
Windows nvolt.exe (or pqvolt.exe, run as nvolt.exe) when it is a byte-for-
byte copy of the binary, as install.sh makes it (another file of that name
is left alone, with a note). The nvolt alias on Linux and macOS is a
symlink and needs nothing. Every file is verified before any is replaced,
and they are replaced together: if one fails, the others are put back.

The install directory must be writable (e.g. /usr/local/bin needs sudo).
Under sudo the channel setting is root's (a note says so). On
Windows the running pqvolt.exe is renamed to pqvolt.exe.old (removed on the
next update).`,
	Example: `  pqvolt self-update --check
  pqvolt self-update
  pqvolt self-update --channel rc      # follow release candidates from now on`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		code, err := runSelfUpdate(ctx, cmd.OutOrStdout(), selfUpdateOptions{
			base:    version,
			build:   buildNumber,
			commit:  buildCommit,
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

type selfUpdateConfig struct {
	Channel string `json:"channel"`
}

// loadChannelSetting reads this machine's channel (stable when unset).
func loadChannelSetting(home string) (release.Channel, error) {
	b, err := os.ReadFile(filepath.Join(home, selfUpdateConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return release.Stable, nil
	}
	if err != nil {
		return "", err
	}
	var c selfUpdateConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Join(home, selfUpdateConfigFile), err)
	}
	ch, err := release.ParseChannelSetting(c.Channel)
	if err != nil {
		return "", fmt.Errorf("%s: %w", filepath.Join(home, selfUpdateConfigFile), err)
	}
	return ch, nil
}

func saveChannelSetting(home string, ch release.Channel) (string, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	b, _ := json.Marshal(selfUpdateConfig{Channel: string(ch)})
	p := filepath.Join(home, selfUpdateConfigFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

func runSelfUpdate(ctx context.Context, out io.Writer, o selfUpdateOptions) (int, error) {
	cur, err := release.ParseBuild(o.base, o.build, o.commit)
	if err != nil {
		return 1, fmt.Errorf("this pqvolt is a local build (version %q), not a release build; self-update only updates release binaries (install one with install.sh)", displayVersion(o.base, o.build, o.commit))
	}
	exe := o.exe
	if exe == "" {
		if exe, err = selfupdate.Executable(); err != nil {
			return 1, fmt.Errorf("cannot find the running binary: %w", err)
		}
	}
	fam, err := selfupdate.FamilyOf(exe)
	if err != nil {
		return 1, err
	}
	home := o.home
	if home == "" {
		hp, err := vault.GetHomePaths()
		if err != nil {
			return 1, err
		}
		home = hp.Root
	}
	setting, err := loadChannelSetting(home)
	if err != nil {
		return 1, err
	}
	if o.channel != "" {
		if fam == release.FamilyDev {
			return 1, fmt.Errorf("%s follows the dev builds; the channel setting (stable or rc) is for %s", selfupdate.NameDev, selfupdate.NameRelease)
		}
		if setting, err = release.ParseChannelSetting(o.channel); err != nil {
			return 1, err
		}
		p, err := saveChannelSetting(home, setting)
		if err != nil {
			return 1, fmt.Errorf("saving the channel: %w", err)
		}
		fmt.Fprintf(out, "Channel set to %s for this machine (%s).\n", setting, p)
	}
	// L7 of the rc1 review: under sudo the pqvolt home is root's, so is the
	// channel setting. Say so instead of adding machinery.
	if fam == release.FamilyRelease && selfUpdateAsRoot() {
		fmt.Fprintf(out, "Note: running as root, so root's channel setting is used (%s: %s), not the one of the user who ran sudo. Change it with: sudo %s self-update --channel stable|rc\n",
			filepath.Join(home, selfUpdateConfigFile), setting, selfupdate.NameRelease)
	}
	keys := o.keys
	if keys == nil {
		if keys, err = release.KeysFor(fam); err != nil {
			return 1, err
		}
	}
	u := &selfupdate.Updater{
		Source:   o.source,
		Keys:     keys,
		Current:  cur,
		Family:   fam,
		Setting:  setting,
		Platform: o.platform,
		Variant:  o.variant,
	}
	if u.Platform == "" {
		u.Platform = selfupdate.Platform()
	}
	if u.Variant == "" {
		u.Variant = selfupdate.BuildVariant()
	}
	ch := release.Effective(fam, setting)
	fmt.Fprintf(out, "This pqvolt: %s, %s family, channel %s, %s %s build, %s\n",
		cur, fam, ch, u.Platform, u.Variant, exe)
	plan, err := u.Check(ctx)
	if err != nil {
		return 1, err
	}
	for _, s := range plan.Skipped {
		fmt.Fprintf(out, "Skipped %s\n", s)
	}
	if !plan.UpdateAvailable() {
		if len(plan.Skipped) > 0 {
			fmt.Fprintf(out, "No update this pqvolt can pull (channel %s): the newer releases above were skipped. Update by hand with install.sh.\n", ch)
		} else {
			fmt.Fprintf(out, "pqvolt is up to date (channel %s).\n", ch)
		}
		return 0, nil
	}
	m := plan.Manifest
	fmt.Fprintf(out, "Update available: %s, release %s (%s; release.json signature verified)\n", m.Build, m.Release, m.Channel)
	fmt.Fprintf(out, "  file    %s\n  sha256  %s\n", plan.Asset.Name, plan.Asset.SHA256)
	if plan.Release.HTMLURL != "" {
		fmt.Fprintf(out, "  release %s\n", plan.Release.HTMLURL)
	}
	if o.check {
		return selfUpdateExitAvailable, nil
	}
	selfupdate.CleanupOld(exe)
	res, err := selfupdate.Apply(ctx, o.source, plan, exe)
	if err != nil {
		if errors.Is(err, selfupdate.ErrNotWritable) {
			return 1, err
		}
		return 1, fmt.Errorf("self-update: %w", err)
	}
	for _, p := range res.Replaced {
		if p != exe {
			fmt.Fprintf(out, "Also updated %s (same release, sha256 checked).\n", p)
		}
	}
	for _, n := range res.Notes {
		fmt.Fprintf(out, "Note: %s.\n", n)
	}
	fmt.Fprintf(out, "Updated pqvolt %s -> %s (%s; signature and sha256 checked).\n", cur, m.Build, exe)
	return 0, nil
}

func init() {
	selfUpdateCmd.Flags().BoolVar(&selfUpdateCheck, "check", false, "Only print what would be pulled; exit 0 = up to date, 10 = update available")
	selfUpdateCmd.Flags().StringVar(&selfUpdateChannel, "channel", "", "Set this machine's channel first and keep it: stable or rc (pqvolt only; pqvolt-dev follows dev)")
	rootCmd.AddCommand(selfUpdateCmd)
}
