package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/spf13/cobra"
)

// `pqvolt release-key`: the maintainers' tool for release.json signatures
// (internal/selfupdate/releasesig.go). Hidden: the signer (deploy/signer)
// and release.yml (dev builds) use it, users do not.
var releaseKeyCmd = &cobra.Command{
	Use:    "release-key",
	Short:  "Release signing key (maintainers): generate, sign release.json, verify",
	Hidden: true,
	Long: `Maintainers' tool for the release.json signature that self-update checks.

  generate --out FILE     new hybrid key (Ed25519 + ML-DSA-65); the private key
                          goes to FILE (mode 0600, never printed), the public key
                          is printed as a line for internal/selfupdate/keys.go
  public --key FILE       print that line again
  sign --key FILE RELEASE_JSON
                          write RELEASE_JSON.sig (only a valid release.json)
  verify (--family release|dev | --key FILE) RELEASE_JSON
                          check RELEASE_JSON.sig against the keys compiled into
                          this pqvolt for that family, or against FILE's key`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
}

var (
	releaseKeyOut    string
	releaseKeyFile   string
	releaseKeyFamily string
)

var releaseKeyGenerateCmd = &cobra.Command{
	Use:   "generate --out FILE",
	Short: "Generate a release signing key",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return releaseKeyGenerate(cmd.OutOrStdout(), releaseKeyOut)
	},
}

var releaseKeyPublicCmd = &cobra.Command{
	Use:   "public --key FILE",
	Short: "Print the public key line of a signing key",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		k, err := selfupdate.LoadSigningKey(releaseKeyFile)
		if err != nil {
			return err
		}
		defer k.Wipe()
		fmt.Fprintln(cmd.OutOrStdout(), selfupdate.GoLiteral(k.Public()))
		return nil
	},
}

var releaseKeySignCmd = &cobra.Command{
	Use:   "sign --key FILE RELEASE_JSON",
	Short: "Sign a release.json (writes RELEASE_JSON.sig)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return releaseKeySign(cmd.OutOrStdout(), releaseKeyFile, args[0])
	},
}

var releaseKeyVerifyCmd = &cobra.Command{
	Use:   "verify (--family release|dev | --key FILE) RELEASE_JSON",
	Short: "Verify RELEASE_JSON.sig",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return releaseKeyVerify(cmd.OutOrStdout(), releaseKeyFamily, releaseKeyFile, args[0])
	},
}

func releaseKeyGenerate(out io.Writer, path string) error {
	if path == "" {
		return errors.New("--out FILE is required (the private key is never printed)")
	}
	seed, err := sign.GenerateSeed()
	if err != nil {
		return err
	}
	defer clear(seed)
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return err
	}
	defer k.Wipe()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// O_EXCL: never overwrite a key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	b := selfupdate.EncodeSigningKey(seed)
	defer clear(b)
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	fmt.Fprintf(out, "Private key written to %s (mode 0600). Keep it there; never copy it to GitHub, the repo or a log.\n", path)
	fmt.Fprintf(out, "Public key (fingerprint %s), for internal/selfupdate/keys.go:\n", k.Public().Fingerprint())
	fmt.Fprintln(out, selfupdate.GoLiteral(k.Public()))
	return nil
}

func releaseKeySign(out io.Writer, keyPath, file string) error {
	if keyPath == "" {
		return errors.New("--key FILE is required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if len(data) > selfupdate.MaxManifestSize {
		return fmt.Errorf("%s is larger than %d bytes", file, selfupdate.MaxManifestSize)
	}
	// Only a valid release.json is ever signed.
	m, err := selfupdate.ParseManifest(data)
	if err != nil {
		return fmt.Errorf("%s: %w; not signing it", file, err)
	}
	k, err := selfupdate.LoadSigningKey(keyPath)
	if err != nil {
		return err
	}
	defer k.Wipe()
	sig, err := selfupdate.SignReleaseJSON(k, data)
	if err != nil {
		return err
	}
	if _, err := selfupdate.VerifyReleaseJSON([]sign.PublicKey{k.Public()}, data, sig); err != nil {
		return err
	}
	tmp := file + ".sig.tmp"
	if err := os.WriteFile(tmp, sig, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, file+".sig"); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	fmt.Fprintf(out, "Signed %s (release %s, %s) with %s: %s.sig\n", file, m.Release, m.Build, k.Public().Fingerprint(), file)
	return nil
}

func releaseKeyVerify(out io.Writer, family, keyPath, file string) error {
	var keys []sign.PublicKey
	switch {
	case family != "" && keyPath != "":
		return errors.New("--family and --key are exclusive")
	case keyPath != "":
		k, err := selfupdate.LoadSigningKey(keyPath)
		if err != nil {
			return err
		}
		keys = []sign.PublicKey{k.Public()}
		k.Wipe()
	case family == "release" || family == "dev":
		var err error
		if keys, err = selfupdate.KeysFor(selfupdate.Family(family)); err != nil {
			return err
		}
	default:
		return errors.New("--family release|dev or --key FILE is required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(file + ".sig")
	if err != nil {
		return err
	}
	fp, err := selfupdate.VerifyReleaseJSON(keys, data, sig)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	fmt.Fprintf(out, "OK: %s.sig verifies (key %s)\n", file, fp)
	return nil
}

func init() {
	releaseKeyGenerateCmd.Flags().StringVar(&releaseKeyOut, "out", "", "File for the private key (created with mode 0600; never overwritten)")
	for _, c := range []*cobra.Command{releaseKeyPublicCmd, releaseKeySignCmd, releaseKeyVerifyCmd} {
		c.Flags().StringVar(&releaseKeyFile, "key", "", "Private key file (from generate)")
	}
	releaseKeyVerifyCmd.Flags().StringVar(&releaseKeyFamily, "family", "", "Verify with the keys compiled into this pqvolt: release or dev")
	releaseKeyCmd.AddCommand(releaseKeyGenerateCmd, releaseKeyPublicCmd, releaseKeySignCmd, releaseKeyVerifyCmd)
	rootCmd.AddCommand(releaseKeyCmd)
}
