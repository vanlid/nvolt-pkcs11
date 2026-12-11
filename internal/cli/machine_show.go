package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Machine codes (25.3, machine QR for approving): the combined fingerprint
// of a machine's classical and post-quantum public keys in its short form
// (hybrid.MachineCode). `machine show` prints this machine's code (and its
// QR with --qr), `machine grant` asks whether the device shows the code of
// the record it is about to grant, `machine list` and `vault show` list it.

var machineShowQR bool

// machineGrantFingerprint is `machine grant --fingerprint`: the code the
// device shows, compared instead of asked.
var machineGrantFingerprint string

var machineShowCmd = &cobra.Command{
	Use:   "show [--qr]",
	Short: "Show this machine's ID and machine code (--qr: as a QR code for the apps)",
	Long: `Show this machine's ID and its machine code: the combined fingerprint of
its classical and post-quantum public keys, e.g. RVYK-WSBT-DU02-5QDS-7K3M.

Whoever grants this machine access compares the code: ` + "`pqvolt machine grant`" + `
prints the code of the record it is about to grant and asks whether this
machine shows it; the pqvolt apps scan the QR code (--qr) with "Approve by
scan" on their Grant screen. The QR code holds only the machine ID and the
code (nvolt://machine?id=...&fp=...): no keys and nothing secret. Git stays
the way the machine reaches the vault (join/upgrade publish it, grant writes
the wraps); the code only checks that the record in the vault is this
machine.

The code is computed from this machine's own keys. When the vault's record
for this machine has other keys, show says so: someone changed the record,
and a grant of it would not be for this machine.

In a signed vault the code also covers this machine's signing key (the key a
vouch pins): it differs from the code in unsigned vaults, and show warns when
the vault's record carries another signing key.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		plain := os.Getenv("NO_COLOR") != "" || !term.IsTerminal(int(os.Stdout.Fd()))
		if machineShowQR && !plain {
			enableVT()
		}
		return runMachineShow(os.Stdout, machineShowQR, plain)
	},
}

// machineCodeLabel is m's code for listings, or why there is none.
func machineCodeLabel(m *types.MachineInfo) string { return machineCodeLabelFor(m, false) }

// machineCodeLabelFor is m's approval code in a vault (signed: the v2 code
// over its signing key too, when m has one).
func machineCodeLabelFor(m *types.MachineInfo, signed bool) string {
	c, err := vaultops.ApprovalCode(m, signed)
	if err != nil {
		return ui.Red("(none: the machine's keys do not decode)")
	}
	return ui.Cyan(c)
}

// ownCodeLabel is this machine's own code for a vault: in a signed vault the
// v2 code over its own signing key (machine-info.json, never the vault's
// record), when it has one.
func ownCodeLabel(mi *types.MachineInfo, signed bool) string { return machineCodeLabelFor(mi, signed) }

// runMachineShow prints this machine's ID and code, with qr also the
// machine QR (writeQR, as `mobile link`) and its payload as text. It warns
// when the vault in reach (local copy, no pull) lists this machine with
// other keys. In a signed vault (or with no vault in reach, on a machine
// with a signing key) the code is the v2 code, which also covers this
// machine's own signing key (review 25.4 A2).
func runMachineShow(w io.Writer, qr, plain bool) error {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("this machine has no identity yet (run `pqvolt init` or `pqvolt machine init`): %w", err)
	}
	inReach, signed := vaultInReach()
	useV2 := mi.Signing != nil && (signed || !inReach)
	code, err := vaultops.ApprovalCode(mi, useV2)
	if err != nil {
		return err
	}
	if qr {
		payload, err := link.EncodeMachine(link.Machine{ID: mi.ID, Code: code})
		if err != nil {
			return err
		}
		fmt.Fprintln(w, "Scan with the pqvolt app (Grant screen > Approve by scan):")
		fmt.Fprintln(w)
		if err := writeQR(w, payload, plain); err != nil {
			return err
		}
		fmt.Fprintln(w)
		defer fmt.Fprintf(w, "QR content: %s\n", payload)
	}
	fmt.Fprintf(w, "Machine: %s\n", mi.ID)
	if mi.PQ != nil {
		fmt.Fprintln(w, "Keys: classical + post-quantum (ML-KEM-768)")
	} else {
		fmt.Fprintln(w, "Keys: classical only (`pqvolt machine upgrade` adds the post-quantum key; the code then changes)")
	}
	fmt.Fprintf(w, "Machine code: %s\n", code)
	if useV2 {
		fmt.Fprintf(w, "Signing key: %s (covered by the machine code: signed vaults)\n", mi.Signing.Fingerprint)
		if v1, err := vaultops.MachineCode(mi); err == nil && !signed {
			fmt.Fprintf(w, "Machine code in unsigned vaults: %s\n", v1)
		}
	}
	if signed && mi.Signing == nil {
		fmt.Fprintln(w, "WARNING: the vault in reach is signed but this machine has no signing key yet: nobody can vouch for it until it has one "+
			"(it is created when it joins the signed vault).")
	}
	rec, listed := vaultRecord(mi.ID)
	if listed && signed && rec.Signing != nil && (mi.Signing == nil || rec.Signing.Public != mi.Signing.Public) {
		fmt.Fprintf(w, "WARNING: the vault's record for %s publishes a signing key (%s) that is not this machine's.\n"+
			"Do not let anyone vouch for it: someone replaced the signing key in git.\n", mi.ID, rec.Signing.Fingerprint)
	}
	if vc, listed := vaultRecordCode(mi.ID); listed && vc != code {
		shown := vc
		if shown == "" {
			shown = "none, its keys do not decode"
		}
		fmt.Fprintf(w, "WARNING: the vault's record for %s does not match this machine's keys (its code: %s).\n"+
			"Do not let anyone grant it: the record was changed after this machine published it.\n", mi.ID, shown)
	}
	return nil
}

// vaultRecordCode returns the code of the vault's record for id in the
// vault in reach ("" when its keys do not decode) and whether it lists id.
// Best effort, no pull: no vault means not listed.
func vaultRecordCode(id string) (string, bool) {
	m, ok := vaultRecord(id)
	if !ok {
		return "", false
	}
	_, signed := vaultInReach()
	c, _ := vaultops.ApprovalCode(m, signed)
	return c, true
}

// vaultRecord is the vault-in-reach's record for id (unverified).
func vaultRecord(id string) (*types.MachineInfo, bool) {
	vaultPath, err := findVaultPath()
	if err != nil {
		return nil, false
	}
	m, err := findVaultMachine(vault.GetVaultPaths(vaultPath, ""), id)
	if err != nil {
		return nil, false
	}
	return m, true
}

// vaultInReach reports whether a vault is in reach and whether it is signed.
func vaultInReach() (inReach, signed bool) {
	vaultPath, err := findVaultPath()
	if err != nil {
		return false, false
	}
	return true, isSignedVault(vaultPath)
}

// grantMachineCode returns the code of the vault's record for machineID and,
// with --fingerprint, refuses unless it is the given code. Nothing has been
// written when it returns an error.
func grantMachineCode(paths *vault.Paths, machineID string) (string, error) {
	m, err := findVaultMachine(paths, machineID)
	if err != nil {
		return "", fmt.Errorf("cannot grant access: %w", err)
	}
	code, err := vaultops.MachineCode(m)
	if err != nil {
		return "", fmt.Errorf("cannot grant access: machine %s has no machine code (its keys in the vault do not decode): %w", machineID, err)
	}
	if machineGrantFingerprint == "" {
		return code, nil
	}
	want, err := hybrid.ParseMachineCode(machineGrantFingerprint)
	if err != nil {
		return "", fmt.Errorf("--fingerprint: %w", err)
	}
	if want != code {
		return "", fmt.Errorf("the machine code of %s in the vault is %s, which does not match --fingerprint %s: nothing was granted "+
			"(the record is not the device you checked; compare with `pqvolt machine show` or the app on that device)",
			machineID, code, want)
	}
	return code, nil
}

// confirmMachineCode asks whether the device shows the printed code. Only
// "y"/"yes" goes on. A stdin that is not a terminal is still read (scripts
// that pipe "y" keep working), with a note on stderr pointing at
// --fingerprint; nothing to read refuses.
func confirmMachineCode() error {
	if !stdinIsTerminal() {
		fmt.Fprintln(os.Stderr, "Note: stdin is not a terminal; the answer is read from it. Scripts should pass --fingerprint <code> instead.")
	}
	fmt.Println()
	ui.Info("Compare it with `pqvolt machine show` or the app's own machine QR on that device.")
	fmt.Printf("%s ", ui.Yellow("Does the device show this code?"))
	fmt.Print("[y/N]: ")
	var response string
	_, _ = fmt.Scanln(&response)
	if a := strings.ToLower(strings.TrimSpace(response)); a != "y" && a != "yes" {
		ui.Warning("Aborted")
		return errAborted("access not granted")
	}
	return nil
}

func init() {
	machineShowCmd.Flags().BoolVar(&machineShowQR, "qr", false, "also print the machine QR code for the apps' Approve by scan")
	machineCmd.AddCommand(machineShowCmd)
}
