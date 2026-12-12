package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"rsc.io/qr"
)

var mobileLinkRepo string
var mobileLinkWithToken bool
var mobileLinkVaultID string

var mobileCmd = &cobra.Command{
	Use:   "mobile",
	Short: "Mobile app helpers",
}

var mobileLinkCmd = &cobra.Command{
	Use:   "link --repo <org/repo | https://github.com/org/repo> [--with-token]",
	Short: "Show a QR code that adds a vault repo to the pqvolt mobile app",
	Long: `Print a QR code (and the link as text) for the pqvolt Android/iOS app's
"Scan QR" button:

  nvolt://add?repo=https://github.com/<org>/<repo>[&token=...]

Only https://github.com repositories are accepted.

A signed vault's ID goes into the link as &vault=<ID> (release 1.0.25.3):
the app pins it from the QR code instead of trusting the repo. Default: the
ID this machine pinned for that repo's org vault (~/.nvolt/orgs), if any;
--vault-id sets it (it must match a pinned one). Without it the app shows
the vault ID and asks.

--with-token also puts a GitHub fine-grained token in the QR code, read from
NVOLT_GITHUB_TOKEN or a hidden prompt (never from the command line). The QR
code then contains a secret: anyone who photographs it gets access to the
repo. Show it only to your own phone. The app keeps using the token for Sync
and Push, so do not delete it on GitHub while the app needs it; use a token
made for that phone (fine-grained, this repo only, Contents read/write), and
revoke it and link again if someone else may have seen the code.

Examples:
  pqvolt mobile link --repo myorg/vault
  NVOLT_GITHUB_TOKEN=github_pat_... pqvolt mobile link --repo myorg/vault --with-token`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		plain := os.Getenv("NO_COLOR") != "" || !term.IsTerminal(int(os.Stdout.Fd()))
		if !plain {
			enableVT()
		}
		return runMobileLink(os.Stdout, mobileLinkRepo, mobileLinkVaultID, mobileLinkWithToken, plain, readGitHubToken)
	},
}

// stdinIsTerminal is a variable so tests can simulate the absence of a TTY.
var stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// readGitHubToken returns NVOLT_GITHUB_TOKEN, else prompts on the terminal
// without echo. It never reads the token from argv.
func readGitHubToken() (string, error) {
	if t := strings.TrimSpace(os.Getenv("NVOLT_GITHUB_TOKEN")); t != "" {
		return t, nil
	}
	if !stdinIsTerminal() {
		return "", errors.New("--with-token: set NVOLT_GITHUB_TOKEN or run in a terminal to be prompted")
	}
	fmt.Fprint(os.Stderr, "GitHub token (input hidden): ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// runMobileLink validates everything first, then prints the QR code of the
// link (with the token when withToken) and the token-free link as text.
func runMobileLink(w io.Writer, repo, vaultID string, withToken, plain bool, readToken func() (string, error)) error {
	if _, err := link.NormalizeRepo(repo); err != nil {
		return err
	}
	vaultID, err := linkVaultID(repo, vaultID)
	if err != nil {
		return err
	}
	public, err := link.BuildWith(repo, vaultID, "")
	if err != nil {
		return err
	}
	full := public
	if withToken {
		tok, err := readToken()
		if err != nil {
			return err
		}
		if tok == "" {
			return errors.New("--with-token: empty token")
		}
		if full, err = link.BuildWith(repo, vaultID, tok); err != nil {
			return err
		}
	}
	l, _ := link.Parse(public)

	fmt.Fprintln(w, "Scan with the pqvolt app (Add repo > Scan QR):")
	fmt.Fprintln(w)
	if err := writeQR(w, full, plain); err != nil {
		return err
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Repo: %s\n", l.Repo)
	if vaultID != "" {
		fmt.Fprintf(w, "Vault ID: %s (%s)\n", sign.ShortVaultID(vaultID), vaultID)
	} else {
		fmt.Fprintln(w, "Vault ID not included (vault unknown here or unsigned): the app will show the vault ID and ask.")
	}
	if withToken {
		fmt.Fprintln(w, "Link (token not shown):")
	} else {
		fmt.Fprintln(w, "Link:")
	}
	fmt.Fprintln(w, public)
	if withToken {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "WARNING: this QR code contains a secret GitHub token. Anyone who photographs")
		fmt.Fprintln(w, "it (or this screen) gets access to the repo. Scan it only with your own phone")
		fmt.Fprintln(w, "and clear the terminal afterwards. The app keeps using this token for Sync and")
		fmt.Fprintln(w, "Push, so keep it on GitHub; best is a token made for this phone (fine-grained,")
		fmt.Fprintln(w, "this repo only, Contents read/write). If someone else may have seen the code,")
		fmt.Fprintln(w, "revoke the token on GitHub and link again with a new one.")
	}
	return nil
}

// linkVaultID is the vault ID for the link of repo: the one this machine
// pinned for that repo (its trust store, location from the repo URL, as
// for an org vault cloned from it), or flagID (checked, and equal to a
// pinned one). "" when neither.
func linkVaultID(repo, flagID string) (string, error) {
	r, err := link.NormalizeRepo(repo)
	if err != nil {
		return "", err
	}
	pinned := ""
	if tp, err := vault.TrustPath(trust.LocationKey(r, "", "")); err == nil {
		tr, err := trust.Load(tp)
		if err != nil {
			// never send a link without the vault ID because the trust
			// file did not load (review 25.4 B-nit)
			return "", err
		}
		pinned = tr.Pinned()
	}
	flagID = strings.TrimSpace(flagID)
	if flagID == "" {
		return pinned, nil
	}
	if err := sign.CheckVaultID(flagID); err != nil {
		return "", fmt.Errorf("--vault-id: %w", err)
	}
	if pinned != "" && pinned != flagID {
		return "", members.VaultIDMismatch(pinned, flagID)
	}
	return flagID, nil
}

// qrQuiet is the quiet-zone width in modules around the QR code.
const qrQuiet = 2

// ANSI black-on-white, so the code scans on dark and light terminals alike.
const (
	ansiQROn  = "\x1b[30;47m"
	ansiQROff = "\x1b[0m"
)

// writeQR prints text as a QR code (level M) with Unicode half blocks, two
// module rows per line. Default: dark modules drawn in black on a white ANSI
// background. plain (NO_COLOR or not a terminal): no escape codes, light
// modules drawn as blocks, for the usual dark terminal background.
func writeQR(w io.Writer, text string, plain bool) error {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return fmt.Errorf("qr: %w", err)
	}
	n := c.Size + 2*qrQuiet
	dark := func(x, y int) bool {
		if y >= n {
			return false // pad an odd last row with light modules
		}
		d := c.Black(x-qrQuiet, y-qrQuiet) // false outside the code
		return d != plain
	}
	var b strings.Builder
	for y := 0; y < n; y += 2 {
		if !plain {
			b.WriteString(ansiQROn)
		}
		for x := 0; x < n; x++ {
			top, bot := dark(x, y), dark(x, y+1)
			switch {
			case top && bot:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bot:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		if !plain {
			b.WriteString(ansiQROff)
		}
		b.WriteByte('\n')
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func init() {
	mobileLinkCmd.Flags().StringVar(&mobileLinkRepo, "repo", "", "vault repo: org/repo or https://github.com/org/repo")
	mobileLinkCmd.Flags().BoolVar(&mobileLinkWithToken, "with-token", false,
		"include a GitHub token (from NVOLT_GITHUB_TOKEN or a hidden prompt) in the QR code")
	mobileLinkCmd.Flags().StringVar(&mobileLinkVaultID, "vault-id", "", "signed vault ID to put in the link (default: the ID pinned for that repo here)")
	_ = mobileLinkCmd.MarkFlagRequired("repo")
	mobileCmd.AddCommand(mobileLinkCmd)
	rootCmd.AddCommand(mobileCmd)
}
