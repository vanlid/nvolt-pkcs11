package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/spf13/cobra"
)

// `pqvolt release-key`: the maintainers' tool for release.json signatures
// (pkg/core/release/releasesig.go). Hidden: the signer (deploy/signer)
// and release.yml (dev builds) use it, users do not.
var releaseKeyCmd = &cobra.Command{
	Use:    "release-key",
	Short:  "Release signing key (maintainers): generate, sign release.json, verify",
	Hidden: true,
	Long: `Maintainers' tool for the release.json signature that self-update checks.

  generate --out FILE     new hybrid key (Ed25519 + ML-DSA-65); the private key
                          goes to FILE (mode 0600, never printed), the public key
                          is printed as a line for pkg/core/release/keys.go
  public --key FILE       print that line again
  sign --key FILE --release TAG RELEASE_JSON
                          write RELEASE_JSON.sig (only a valid release.json
                          for release TAG)
  sign --key FILE --release TAG --from UNSIGNED_JSON [--add APP_FILE]... RELEASE_JSON
                          (the signer) write RELEASE_JSON = UNSIGNED_JSON plus
                          each app file (name, sha256, size; e.g. the signed
                          pqvolt-android.apk), then sign it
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
	releaseKeyFrom   string
	releaseKeyAdd    []string
	releaseKeyTag    string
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
		k, err := release.LoadSigningKey(releaseKeyFile)
		if err != nil {
			return err
		}
		defer k.Wipe()
		fmt.Fprintln(cmd.OutOrStdout(), release.GoLiteral(k.Public()))
		return nil
	},
}

var releaseKeySignCmd = &cobra.Command{
	Use:   "sign --key FILE --release TAG [--from UNSIGNED_JSON --add APP_FILE...] RELEASE_JSON",
	Short: "Sign a release.json (writes RELEASE_JSON.sig)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if releaseKeyFrom != "" {
			if err := releaseJSONFrom(releaseKeyFrom, releaseKeyAdd, args[0], releaseKeyTag); err != nil {
				return err
			}
		} else if len(releaseKeyAdd) > 0 {
			return errors.New("--add needs --from")
		}
		return releaseKeySign(cmd.OutOrStdout(), releaseKeyFile, args[0], releaseKeyTag)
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
	b := release.EncodeSigningKey(seed)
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
	fmt.Fprintf(out, "Public key (fingerprint %s), for pkg/core/release/keys.go:\n", k.Public().Fingerprint())
	fmt.Fprintln(out, release.GoLiteral(k.Public()))
	return nil
}

// parseForRelease reads file as a valid release.json for release tag (the
// caller's expectation, never taken from the file: L1 of the rc1 review).
func parseForRelease(file, tag string) (*release.Manifest, []byte, error) {
	if tag == "" {
		return nil, nil, errors.New("--release TAG is required (the release this release.json must be for)")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > release.MaxManifestSize {
		return nil, nil, fmt.Errorf("%s is larger than %d bytes", file, release.MaxManifestSize)
	}
	m, err := release.ParseManifest(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w; not signing it", file, err)
	}
	if m.Release != tag {
		return nil, nil, fmt.Errorf("%s is for release %s, not %s; not signing it", file, m.Release, tag)
	}
	return m, data, nil
}

// releaseJSONFrom writes out = the release.json from (release-unsigned.json,
// for release tag) with each app file in add listed
// (release.Manifest.AddAsset; only kind app, never a name already listed).
// Same layout as release-json.sh.
func releaseJSONFrom(from string, add []string, out, tag string) error {
	m, _, err := parseForRelease(from, tag)
	if err != nil {
		return err
	}
	for _, f := range add {
		name := filepath.Base(f)
		if kind, _, _ := release.ClassifyAsset(name); kind != release.KindApp {
			return fmt.Errorf("--add %s: only app files are added to a release.json", name)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		if err := m.AddAsset(name, hex.EncodeToString(sum[:]), int64(len(b))); err != nil {
			return err
		}
	}
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, m.Marshal(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, out); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func releaseKeySign(out io.Writer, keyPath, file, tag string) error {
	if keyPath == "" {
		return errors.New("--key FILE is required")
	}
	// Only a valid release.json for the expected release is ever signed.
	m, data, err := parseForRelease(file, tag)
	if err != nil {
		return err
	}
	k, err := release.LoadSigningKey(keyPath)
	if err != nil {
		return err
	}
	defer k.Wipe()
	sig, err := release.SignReleaseJSON(k, data)
	if err != nil {
		return err
	}
	if _, err := release.VerifyReleaseJSON([]sign.PublicKey{k.Public()}, data, sig); err != nil {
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
		k, err := release.LoadSigningKey(keyPath)
		if err != nil {
			return err
		}
		keys = []sign.PublicKey{k.Public()}
		k.Wipe()
	case family == "release" || family == "dev":
		var err error
		if keys, err = release.KeysFor(release.Family(family)); err != nil {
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
	fp, err := release.VerifyReleaseJSON(keys, data, sig)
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
	releaseKeySignCmd.Flags().StringVar(&releaseKeyTag, "release", "", "The release (tag) RELEASE_JSON must be for: v<base>-rc<M>, v<base> or dev (required)")
	releaseKeySignCmd.Flags().StringVar(&releaseKeyFrom, "from", "", "Build RELEASE_JSON from this release-unsigned.json first")
	releaseKeySignCmd.Flags().StringArrayVar(&releaseKeyAdd, "add", nil, "With --from: an app file to list (e.g. the signed pqvolt-android.apk); repeatable")
	releaseKeyVerifyCmd.Flags().StringVar(&releaseKeyFamily, "family", "", "Verify with the keys compiled into this pqvolt: release or dev")
	releaseKeyCmd.AddCommand(releaseKeyGenerateCmd, releaseKeyPublicCmd, releaseKeySignCmd, releaseKeyVerifyCmd)
	rootCmd.AddCommand(releaseKeyCmd)
}
