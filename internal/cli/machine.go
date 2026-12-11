package cli

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iluxav/nvolt/internal/config"
	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

var machineCmd = &cobra.Command{
	Use:   "machine",
	Short: "Manage machine access and keys",
	Long:  `Add or remove machines from the vault access list.`,
}

var machineAddPubkeyFile string
var machineAddPKCS11 bool
var machineAddPKCS11Module string
var machineAddPKCS11URI string

var machineAddCmd = &cobra.Command{
	Use:   "add [name]",
	Short: "Add a new machine and generate its keypair",
	Long: `Generate a new keypair for a machine (CI/CD or another device), or
register one from an existing public key instead of generating a software one.

Example:
  pqvolt machine add ci-server
  pqvolt machine add alice-laptop
  pqvolt machine add alice-laptop --pubkey alice-pub.pem
  pqvolt machine add ci-server --pkcs11 --pkcs11-module /usr/lib/softhsm/libsofthsm2.so \
    --pkcs11-uri 'pkcs11:token=my-token;id=%01;type=private'`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		machineName := args[0]
		addSource := machineAddSource{
			pubkeyFile: machineAddPubkeyFile,
			pkcs11:     machineAddPKCS11,
			module:     machineAddPKCS11Module,
			uri:        machineAddPKCS11URI,
		}
		return runMachineAdd(machineName, addSource)
	},
}

// machineAddSource selects where `machine add` gets the machine's RSA public
// key from: an existing PEM file (--pubkey), an existing PKCS#11 token key
// (--pkcs11 + --pkcs11-module/--pkcs11-uri), or neither (generate a fresh
// software keypair, the original behavior).
type machineAddSource struct {
	pubkeyFile string // --pubkey
	pkcs11     bool   // --pkcs11
	module     string // --pkcs11-module
	uri        string // --pkcs11-uri
}

// machineAddPublicKey returns the RSA public key to register for `machine
// add`, from the chosen external source. It returns a nil key and nil error
// when s is empty, telling the caller to generate a software keypair instead.
func machineAddPublicKey(s machineAddSource) (*rsa.PublicKey, error) {
	if s.pubkeyFile != "" && s.pkcs11 {
		return nil, fmt.Errorf("choose one of --pubkey or --pkcs11, not both")
	}

	var pub *rsa.PublicKey
	switch {
	case s.pubkeyFile != "":
		data, err := os.ReadFile(s.pubkeyFile)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", s.pubkeyFile, err)
		}
		if pub, err = crypto.DecodePublicKeyPEM(data); err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}
	case s.pkcs11:
		// nil identity: `machine add --pkcs11` registers whichever key the user
		// selects (no existing identity to pin against, unlike rebind).
		module, uri, err := resolveEnrollTarget(s.module, s.uri, nil)
		if err != nil {
			return nil, err
		}
		if pub, err = ReadTokenPublicKey(module, uri); err != nil {
			return nil, err
		}
	default:
		return nil, nil
	}

	if pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("RSA key is %d bits; minimum 2048 required", pub.N.BitLen())
	}
	return pub, nil
}

var machineRmNoRotate, machineRmForce bool

var machineRmCmd = &cobra.Command{
	Use:   "rm <name> [<name>...]",
	Short: "Remove machines and revoke their access",
	Long: `Remove one or more machines: their machine files and their wraps in every
environment (every project of an org vault), then rotate each affected
environment's master key once, so the removed machines cannot decrypt the
secrets with a key they may have kept.

Everything is computed in memory first; if any step fails nothing is
written. Org vaults are committed and pushed once at the end; a failed push
rolls the local changes back.

Refused: removing the current machine, removing every machine that holds an
environment's key (unless --force), and removing a machine that holds an
environment this machine has no access to (with or without --no-rotate: run
it from a machine with access to every environment it is in).

--force removes the last machines that can open an environment anyway: that
environment's secrets stay in the vault but nobody can decrypt them any more
(they are not rotated; there is nobody to wrap a new key for). Only for
retiring an environment; the confirmation names each such environment.

--no-rotate removes without rotating. In vaults this fork manages (hybrid
marker, policy file or ML-KEM machines) it records a "rotation pending" entry
per environment (.rotation-pending.json next to keyinfo.json, ignored by
upstream nvolt), shown by 'pqvolt status' and cleared by 'pqvolt rotate'.

Example:
  pqvolt machine rm ci-server
  pqvolt machine rm alice-laptop old-ci
  pqvolt machine rm --no-rotate alice-laptop
  pqvolt machine rm --force last-ci   # retires environments only it can open`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMachineRmWith(args, machineRmNoRotate, machineRmForce)
	},
}

var machineListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all machines with access",
	Long:  `Display all machines that have access to the vault.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMachineList()
	},
}

var machineGrantCmd = &cobra.Command{
	Use:   "grant [machine-id]",
	Short: "Grant a machine access to an environment",
	Long: `Grant a specific machine access to decrypt secrets in an environment.

grant prints the machine's code (the combined fingerprint of its classical
and post-quantum public keys in the vault) and asks "Does the device show
this code? [y/N]". Compare it with ` + "`pqvolt machine show`" + ` (or the app's own
machine QR) on that device: anyone with push access can write a machine
record, the code is what ties it to the device. Only "y" or "yes" grants; no
answer (also a stdin that is not a terminal and has nothing to read) refuses.

--fingerprint <code> is for scripts: the code is compared instead of asked
(case, spaces and dashes do not matter); a mismatch refuses and grants
nothing.

Examples:
  pqvolt machine grant ci-server
  pqvolt machine grant ci-server -e production
  pqvolt machine grant alice-laptop -p myproject -e staging
  pqvolt machine grant ci-server --fingerprint RVYK-WSBT-DU02-5QDS-7K3M`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		machineID := args[0]
		environment, _ := cmd.Flags().GetString("env")
		project, _ := cmd.Flags().GetString("project")
		yes, _ := cmd.Flags().GetBool("yes")
		readmit, _ := cmd.Flags().GetBool("readmit")
		return runMachineGrantWith(machineID, environment, project, yes, readmit)
	},
}

func runMachineAdd(machineName string, addSource machineAddSource) error {
	if err := vault.ValidateMachineName(machineName); err != nil {
		return err
	}
	ui.Step("%s", fmt.Sprintf("Adding machine: %s", ui.Cyan(machineName)))

	// Find vault path (local or global)
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Pull latest changes in global mode BEFORE doing any work
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		ui.Success("Repository up to date")
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}

	// Signed vaults: machines registered by someone else have no pq or
	// signing key, so they could never be members.
	if sc, err := openSigned(vaultPath, ""); err != nil {
		return err
	} else if sc != nil {
		sc.close()
		return errMachineAddSigned
	}

	// Resolve the machine's public key: from --pubkey/--pkcs11 if given,
	// otherwise generate a fresh software keypair (the original behavior).
	externalPub, err := machineAddPublicKey(addSource)
	if err != nil {
		return err
	}

	var publicKey *rsa.PublicKey
	var privateKeyPEM []byte // stays nil for external sources: no local private key to distribute
	if externalPub != nil {
		ui.Step("Registering provided public key")
		publicKey = externalPub
	} else {
		ui.Step("Generating keypair")
		privateKey, err := crypto.GenerateRSAKeypair()
		if err != nil {
			return fmt.Errorf("failed to generate keypair: %w", err)
		}
		publicKey = &privateKey.PublicKey
		if privateKeyPEM, err = crypto.EncodePrivateKeyPEM(privateKey); err != nil {
			return fmt.Errorf("failed to encode private key: %w", err)
		}
	}

	publicKeyPEM, err := crypto.EncodePublicKeyPEM(publicKey)
	if err != nil {
		return fmt.Errorf("failed to encode public key: %w", err)
	}

	fingerprint, err := crypto.GenerateFingerprint(publicKey)
	if err != nil {
		return fmt.Errorf("failed to generate fingerprint: %w", err)
	}

	// Create machine info
	// Use custom name from user input, fallback to machineName as hostname
	machineID := vault.GenerateMachineID(machineName, machineName, fingerprint)
	machineInfo := &types.MachineInfo{
		ID:          machineID,
		PublicKey:   string(publicKeyPEM),
		Fingerprint: fingerprint,
		Hostname:    machineName,
		Description: fmt.Sprintf("Machine: %s", machineName),
		CreatedAt:   time.Now(),
	}

	// Add to vault (machines are at root level, so use empty project name)
	paths := vault.GetVaultPaths(vaultPath, "")
	if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
		return fmt.Errorf("failed to add machine to vault: %w", err)
	}

	// Auto-commit and push in global mode
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Committing and pushing changes to repository")

		commitMsg := fmt.Sprintf("Add machine: %s", machineName)
		if err := git.CommitAndPush(repoPath, commitMsg, vault.MachinesDir); err != nil {
			return fmt.Errorf("failed to commit and push changes (local changes rolled back, no machine was added): %w", err)
		}

		ui.Success("Changes committed and pushed")
	}

	// Report (and show the private key) only once the commit and push
	// (global mode) succeeded.
	if privateKeyPEM != nil {
		ui.Success("Machine added successfully")
		ui.PrintKeyValue("  Machine ID", machineID)
		ui.PrintKeyValue("  Fingerprint", fingerprint)
		ui.Section("Private key (save this securely for the new machine):")
		fmt.Printf("%s%s%s\n", ui.Gray("---\n"), string(privateKeyPEM), ui.Gray("---"))
		ui.Section("To use this machine:")
		ui.Info("  1. Save the private key to ~/.nvolt/private_key.pem on the target machine")
		ui.Info("  2. Set permissions: chmod 600 ~/.nvolt/private_key.pem")
		ui.Info("  3. Save the machine info to ~/.nvolt/machines/machine-info.json")
	} else {
		// External source (--pubkey/--pkcs11): the private key never passed
		// through this process, so there is nothing to distribute — the
		// target machine already holds it (or its token does). Keep the
		// default output to the registration + grant hint; fingerprint and
		// the source (pubkey file path / token uri) are technical detail
		// behind --verbose. ui.Verbose is single-pass Printf (format+args,
		// no re-parse), so these need no "%" escaping as %s arguments.
		ui.Verbose("  Fingerprint: %s", fingerprint)
		if addSource.pubkeyFile != "" {
			ui.Verbose("  Source: %s", addSource.pubkeyFile)
		} else if addSource.uri != "" {
			ui.Verbose("  Source: %s", addSource.uri)
		}
		ui.Info("Registered %s", machineID)
		ui.Info("Grant it access to an environment with: pqvolt machine grant %s -e <environment>", machineID)
	}

	return nil
}

// errMachineAddSigned: `machine add` in a signed vault.
var errMachineAddSigned = errors.New("machine add cannot register machines in a signed vault (they have no post-quantum or signing key): run 'pqvolt join' on that machine instead")

// ErrAborted is returned when the user declines a confirmation prompt (or
// stdin gives no answer), so a script sees a failure instead of exit 0 for an
// action that did not happen (rc2 item 25 F).
var ErrAborted = errors.New("aborted at the confirmation prompt")

func errAborted(what string) error { return fmt.Errorf("%w: %s", ErrAborted, what) }

// rmEnv is one environment that holds wraps of machines being removed.
type rmEnv struct {
	project string
	env     string
	paths   *vault.Paths
	cv      vaultops.Vault
	ids     []string // machines being removed that have a wrap here
}

func (e rmEnv) label() string {
	if e.project == "" {
		return e.env
	}
	return e.project + "/" + e.env
}

func runMachineRm(names []string, noRotate bool) error {
	return runMachineRmWith(names, noRotate, false)
}

// runMachineRmWith is `machine rm`. force allows removing the last machines
// holding an environment's key (rc2 item 25 D): those environments are not
// rotated or marked rotation-pending, their wraps are just removed.
func runMachineRmWith(names []string, noRotate, force bool) (err error) {
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	global := vault.IsGlobalMode(vaultPath)
	var repoPath string
	if global {
		repoPath = vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		ui.Success("Repository up to date")
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}

	sc, err := openSigned(vaultPath, "")
	if err != nil {
		return err
	}
	defer sc.close()

	rootPaths := vault.GetVaultPaths(vaultPath, "")
	machines, err := vault.ListMachines(rootPaths)
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}
	var ids []string
	seen := map[string]bool{}
	for _, name := range names {
		id, err := resolveMachineToRemove(machines, name)
		if err != nil {
			return err
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	self, _ := vault.GetCurrentMachineID()
	if self != "" && seen[self] {
		return fmt.Errorf("refusing to remove the current machine (%s): run 'pqvolt machine rm' from another machine", self)
	}

	projects := []string{""}
	if global {
		projects = orgProjects(vaultPath)
	}
	var affected []rmEnv
	for _, project := range projects {
		paths := vault.GetVaultPaths(vaultPath, project)
		cv := vault.CoreVault(paths)
		if err := cv.CheckNoRotationLeftovers(); err != nil {
			return err
		}
		envDirs, err := vault.ListDirs(paths.WrappedKeys)
		if err != nil {
			return err
		}
		sort.Strings(envDirs)
		for _, d := range envDirs {
			e := rmEnv{project: project, env: vault.GetDirName(d), paths: paths, cv: cv}
			for _, id := range ids {
				if vault.FileExists(paths.GetWrappedKeyPath(e.env, id)) {
					e.ids = append(e.ids, id)
				}
			}
			if len(e.ids) > 0 {
				affected = append(affected, e)
			}
		}
	}

	var orphaned, cannot []string
	isOrphaned := map[string]bool{}
	for _, e := range affected {
		var holders []string
		if sc != nil {
			holders, err = signedHoldersAfter(e.paths, e.env, ids, sc)
		} else {
			holders, err = e.cv.HoldersAfter(e.env, ids)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", e.label(), err)
		}
		if len(holders) == 0 {
			orphaned = append(orphaned, e.label())
			isOrphaned[e.label()] = true
			continue // nobody left to rotate for; with --force its wraps are just removed
		}
		if self == "" || !vault.FileExists(e.paths.GetWrappedKeyPath(e.env, self)) {
			cannot = append(cannot, e.label())
		}
	}
	if len(orphaned) > 0 && !force {
		return fmt.Errorf("refusing: removing %s would leave no machine holding the key of %s (its secrets would become unreadable); grant another machine first, or pass --force to retire it (nothing changed)",
			strings.Join(ids, ", "), strings.Join(orphaned, ", "))
	}
	// Q15 (user ruling 2026-12-11): only a machine that can open every
	// environment the removed machines hold may remove them, with or without
	// rotation (a removal elsewhere would leave keys they know unrotated).
	if len(cannot) > 0 {
		return fmt.Errorf("this machine has no access to %s, so it cannot remove %s: run the removal from a machine with access to every environment it is in (nothing changed)",
			strings.Join(cannot, ", "), strings.Join(ids, ", "))
	}

	ui.Section("Removing:")
	for _, id := range ids {
		ui.Substep(id)
	}
	if len(affected) > 0 {
		var labels []string
		for _, e := range affected {
			labels = append(labels, e.label())
		}
		if noRotate {
			ui.Info("Access removed without key rotation in: %s", strings.Join(labels, ", "))
		} else {
			var rot []string
			for _, l := range labels {
				if !isOrphaned[l] {
					rot = append(rot, l)
				}
			}
			if len(rot) > 0 {
				ui.Info("Master key rotated once in: %s", strings.Join(rot, ", "))
			}
		}
		if len(orphaned) > 0 {
			ui.Warning("--force: NO machine will be able to open %s any more (its secrets stay, unreadable for everyone)", strings.Join(orphaned, ", "))
		}
	}
	fmt.Printf("\n%s %s? This cannot be undone. (yes/no): ", ui.Yellow("Remove"), ui.Cyan(strings.Join(ids, ", ")))
	var response string
	fmt.Scanln(&response)
	if response != "yes" {
		ui.Warning("Aborted")
		return errAborted("nothing removed")
	}

	if sc != nil {
		if err := rmSigned(sc, ids, affected, isOrphaned, noRotate); err != nil {
			return err
		}
		pinMode := ""
		if cur, err := vault.LoadMachineInfo(); err == nil && cur.KeySource != nil {
			pinMode = cur.KeySource.PinMode
		}
		for _, id := range ids {
			offerForget(id, false, pinMode)
		}
		return nil
	}

	var ch vaultops.Changes
	for _, id := range ids {
		ch.Remove = append(ch.Remove, rootPaths.GetMachineInfoPath(id))
	}
	managed := false
	if noRotate {
		if managed, err = vault.CoreVault(rootPaths).Managed(); err != nil {
			return err
		}
		by := self
		if by == "" {
			by = "unknown"
		}
		now := time.Now().UTC().Truncate(time.Second)
		for _, e := range affected {
			for _, id := range e.ids {
				ch.Remove = append(ch.Remove, e.paths.GetWrappedKeyPath(e.env, id))
				if managed && !isOrphaned[e.label()] {
					ch.Pending = append(ch.Pending, vaultops.PendingRemoval{Vault: e.cv, Env: e.env,
						Removal: vaultops.Removal{MachineID: id, RemovedAt: now, RemovedBy: by}})
				}
			}
		}
	} else if len(affected) > len(orphaned) {
		if err := EnsureMachineInitialized(); err != nil {
			return err
		}
		if err := checkOwnPQPublished(rootPaths); err != nil {
			return err
		}
		ck, closeDec, err := loadClassicalKey()
		if err != nil {
			return fmt.Errorf("failed to load machine key: %w", err)
		}
		defer func() { _ = closeDec() }()
		pq, err := loadPQKey()
		if err != nil {
			return fmt.Errorf("failed to load machine pq key: %w", err)
		}
		for _, e := range affected {
			if isOrphaned[e.label()] {
				continue // removed below, not rotated
			}
			ui.Step("%s", fmt.Sprintf("Preparing new master key for %s", ui.Cyan(e.label())))
			p, err := prepareRevocation(e.paths, e.cv, e.env, ck, pq, self, e.ids)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			ch.Rotations = append(ch.Rotations, p)
		}
	}

	if !noRotate {
		for _, e := range affected {
			if isOrphaned[e.label()] {
				for _, id := range e.ids {
					ch.Remove = append(ch.Remove, e.paths.GetWrappedKeyPath(e.env, id))
				}
			}
		}
	}

	var cp *git.Checkpoint
	if global {
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
		}
		defer func() {
			if err == nil {
				return
			}
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
		}()
	}
	if err := vaultops.Apply(ch); err != nil {
		return err
	}
	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Remove machine(s): %s", strings.Join(ids, ", "))
		if !noRotate && len(ch.Rotations) > 0 {
			msg += " (master keys rotated)"
		}
		addPaths := append([]string{vault.MachinesDir}, projects...)
		if err := git.CommitAndPush(repoPath, msg, addPaths...); err != nil {
			return fmt.Errorf("failed to commit and push (local changes rolled back, nothing removed): %w", err)
		}
		ui.Success("Changes committed and pushed")
	}
	ui.Success("%s", fmt.Sprintf("Removed %s", strings.Join(ids, ", ")))
	for _, p := range ch.Rotations {
		ui.Substep(fmt.Sprintf("%s: re-encrypted %d secret(s), new key wrapped for %d machine(s)", p.Env(), p.Secrets(), len(p.Machines())))
	}
	if noRotate && len(affected) > 0 {
		if managed {
			ui.Warning("Key rotation pending: the removed machines can still decrypt with the old master key until you run 'pqvolt rotate' (shown by 'pqvolt status')")
		} else {
			ui.Warning("Not rotated: the removed machines keep a readable old master key until you run 'pqvolt rotate' (no rotation pending marker in a vault not managed by this fork)")
		}
	}

	// rc2 item 26: key material of a removed machine that this computer
	// still holds (an old identity of this computer) is offered for
	// `machine forget`; never deleted automatically.
	pinMode := ""
	if cur, err := vault.LoadMachineInfo(); err == nil && cur.KeySource != nil {
		pinMode = cur.KeySource.PinMode
	}
	for _, id := range ids {
		offerForget(id, false, pinMode)
	}
	return nil
}

// resolveMachineToRemove finds the machine named name (ID or hostname),
// asking when several match.
func resolveMachineToRemove(machines []*types.MachineInfo, name string) (string, error) {
	var matching []*types.MachineInfo
	for _, m := range machines {
		if m.Hostname == name || m.ID == name {
			matching = append(matching, m)
		}
	}
	for _, m := range matching {
		if m.ID == name {
			return m.ID, nil
		}
	}
	switch len(matching) {
	case 0:
		return "", fmt.Errorf("no machine found with name or ID: %s", name)
	case 1:
		return matching[0].ID, nil
	}
	ui.Section(fmt.Sprintf("Multiple machines named %s:", name))
	for i, m := range matching {
		ui.Info(fmt.Sprintf("%d. %s (Fingerprint: %s)", i+1, ui.Cyan(m.ID), ui.Gray(m.Fingerprint)))
	}
	fmt.Print("\nEnter number to remove: ")
	var choice int
	fmt.Scanln(&choice)
	if choice < 1 || choice > len(matching) {
		return "", fmt.Errorf("invalid choice")
	}
	return matching[choice-1].ID, nil
}

// prepareRevocation is prepareRotation that also drops revoke's wraps.
func prepareRevocation(paths *vault.Paths, cv vaultops.Vault, env string, ck hybrid.ClassicalKey, pq hybrid.PQKey, self string, revoke []string) (*vaultops.RotatePlan, error) {
	oldKey, err := vault.UnwrapMasterKey(paths, env, ck, pq)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(oldKey)
	newKey, err := crypto.GenerateAESKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate new master key: %w", err)
	}
	defer crypto.ZeroBytes(newKey)
	return cv.PrepareRevoke(env, oldKey, newKey, self, revoke)
}

func runMachineList() error {
	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Org vault: pull first like the other read commands, but best effort:
	// a list is still useful offline, so a failed pull only says the list
	// may be out of date (rc2 full test 10.M2).
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		if err := git.SafePull(repoPath); err != nil {
			ui.Warning("%s", fmt.Sprintf("Could not pull %s, showing the local copy (may be out of date): %v", repoPath, firstLine(err.Error())))
		}
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		ui.Warning("%s", firstLine(err.Error()))
	}

	// List machines (machines are at root level)
	paths := vault.GetVaultPaths(vaultPath, "")
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}

	// Signed vaults: each machine's membership status.
	status := map[string]string{}
	sc, err := openSigned(vaultPath, "")
	if err != nil {
		return err
	}
	if sc != nil {
		defer sc.close()
		ms, err := sc.sv.Machines()
		if err != nil {
			return err
		}
		for _, m := range ms {
			status[m.Info.ID] = machineStatusLabel(m)
		}
	}

	if len(machines) == 0 {
		ui.Warning("No machines found in vault")
		return nil
	}

	ui.Section(fmt.Sprintf("Machines (%d):", len(machines)))
	for _, m := range machines {
		ui.PrintKeyValue("  ID", ui.Cyan(m.ID))
		ui.PrintKeyValue("  Hostname", m.Hostname)
		ui.PrintKeyValue("  Protection", keyprovider.FormatTags(keyprovider.MachineTags(m, "")))
		ui.PrintKeyValue("  Fingerprint", ui.Gray(m.Fingerprint))
		ui.PrintKeyValue("  Machine code", machineCodeLabelFor(m, sc != nil))
		if st, ok := status[m.ID]; ok {
			ui.PrintKeyValue("  Status", st)
		}
		ui.PrintKeyValue("  Created", ui.Gray(m.CreatedAt.Format(time.RFC3339)))
		if m.Description != "" {
			ui.PrintKeyValue("  Description", m.Description)
		}
		fmt.Println()
	}

	return nil
}

func runMachineGrant(machineID, environment, project string) error {
	return runMachineGrantWith(machineID, environment, project, false, false)
}

// runMachineGrantWith is `machine grant`; yes and readmit (signed vaults)
// answer the vouch / re-admission confirmations.
func runMachineGrantWith(machineID, environment, project string, yes, readmit bool) error {
	ui.Step("%s", fmt.Sprintf("Granting access to machine: %s", ui.Cyan(machineID)))

	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Pull latest changes in global mode BEFORE doing any work
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		ui.Success("Repository up to date")

		// Detect or use provided project name
		if project == "" {
			cwd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("failed to get current directory: %w", err)
			}
			detectedProject, _, err := config.GetProjectName(cwd, "")
			if err != nil {
				return fmt.Errorf("failed to detect project name. Use -p flag to specify: %w", err)
			}
			project = detectedProject
		}
	}

	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}

	// Get vault paths
	paths := vault.GetVaultPaths(vaultPath, project)

	if sc, err := openSigned(vaultPath, project); err != nil {
		return err
	} else if sc != nil {
		defer sc.close()
		// --fingerprint binds a signed grant to the device too (the v2
		// code covers the signing key): a mismatch grants and vouches
		// nothing.
		return grantSigned(sc, machineID, environment, project, yes, readmit, machineGrantFingerprint)
	}

	// Get current machine info for grantedBy
	currentMachine, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load current machine info: %w", err)
	}

	if err := checkOwnPQPublished(paths); err != nil {
		return err
	}

	// Refuse before asking: a machine the vault policy cannot wrap for
	// (policy hybrid and no pq block) gets a clear error naming it and
	// `pqvolt machine upgrade`, and nothing is written.
	if err := preflightGrant(paths, environment, machineID); err != nil {
		return fmt.Errorf("cannot grant access: %w", err)
	}

	// The machine code (combined fingerprint of the record's classical and
	// pq keys) binds the grant to the device in front of the user: anyone
	// with push access could have written machines/<id>.json.
	code, err := grantMachineCode(paths, machineID)
	if err != nil {
		return err
	}

	// Display grant details
	fmt.Println()
	if project != "" {
		ui.PrintKeyValue("  Project", ui.Cyan(project))
	}
	ui.PrintKeyValue("  Environment", ui.Cyan(environment))
	ui.PrintKeyValue("  Machine", ui.Cyan(machineID))
	ui.PrintKeyValue("  Machine code", ui.Cyan(code))

	if machineGrantFingerprint != "" {
		ui.Success("Machine code matches --fingerprint")
	} else if err := confirmMachineCode(); err != nil {
		return err
	}

	// Load master key for the environment
	ui.Step("Loading master key")
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return fmt.Errorf("failed to load machine key: %w", err)
	}
	defer func() { _ = closeDec() }()
	pq, err := loadPQKey()
	if err != nil {
		return fmt.Errorf("failed to load machine pq key: %w", err)
	}
	masterKey, err := vault.UnwrapMasterKey(paths, environment, ck, pq)
	if err != nil {
		// Check if it's an access denied error
		if strings.Contains(err.Error(), "access denied") || strings.Contains(err.Error(), "no such file or directory") {
			ui.Error("%s", fmt.Sprintf("You don't have access to the '%s' environment", ui.Cyan(environment)))
			fmt.Println()
			ui.Info("To grant access to another machine, you must first have access to the environment yourself.")
			ui.Info(fmt.Sprintf("Ask someone with access to run: %s", ui.Gray(fmt.Sprintf("pqvolt machine grant %s -e %s", currentMachine.ID, environment))))
			return nil
		}
		return fmt.Errorf("failed to unwrap master key: %w", err)
	}
	defer crypto.ZeroBytes(masterKey)
	ui.Success("Master key loaded")

	// Grant access to the machine
	ui.Step("%s", fmt.Sprintf("Granting access to %s", ui.Cyan(machineID)))
	wasGranted, err := vault.GrantMachineAccess(paths, environment, machineID, masterKey, currentMachine.ID)
	if err != nil {
		return fmt.Errorf("failed to grant access: %w", err)
	}

	// Auto-commit and push in global mode
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Committing and pushing changes to repository")

		commitMsg := fmt.Sprintf("Grant %s access to %s environment", machineID, environment)
		if project != "" {
			commitMsg = fmt.Sprintf("Grant %s access to %s/%s", machineID, project, environment)
		}

		// Commit and push
		if err := git.CommitAndPush(repoPath, commitMsg, project, "machines"); err != nil {
			if wasGranted {
				return fmt.Errorf("failed to commit and push changes (local changes rolled back, nothing was granted): %w", err)
			}
			return fmt.Errorf("failed to commit and push changes: %w", err)
		}

		ui.Success("Changes committed and pushed")
	}

	// Report only once the commit and push (global mode) succeeded.
	if wasGranted {
		ui.Success("%s", fmt.Sprintf("Access granted to %s", ui.Cyan(machineID)))
		fmt.Println()
		ui.Info(fmt.Sprintf("Machine %s can now decrypt secrets in environment %s",
			ui.Cyan(machineID), ui.Cyan(environment)))
	} else {
		ui.Success("%s", fmt.Sprintf("Machine %s already has access to environment %s",
			ui.Cyan(machineID), ui.Cyan(environment)))
		fmt.Println()
		ui.Info("No changes needed")
	}

	return nil
}

// preflightGrant checks, without writing, that machineID exists and can be
// wrapped for under the vault policy. A machine that already has a wrap in
// environment needs no new wrap (the grant is a no-op) and is not checked.
func preflightGrant(paths *vault.Paths, environment, machineID string) error {
	if vault.FileExists(paths.GetWrappedKeyPath(environment, machineID)) {
		return nil
	}
	m, err := findVaultMachine(paths, machineID)
	if err != nil {
		return err
	}
	return vault.CoreVault(paths).CheckWrappable(m)
}

// findVaultPath tries to find the vault in local or global mode. A vault
// that holds a symbolic link is refused (vault.CheckVaultLinks).
func findVaultPath() (string, error) {
	p, err := findVaultPathUnchecked()
	if err != nil {
		return "", err
	}
	if err := vault.CheckVaultLinks(p); err != nil {
		return "", err
	}
	return p, nil
}

func findVaultPathUnchecked() (string, error) {
	// Try local mode first
	if localPath, ok := vault.FindLocalVault(); ok {
		return localPath, nil
	}

	// Try to find global vault in ~/.nvolt/orgs
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		return "", fmt.Errorf("vault not found. Run 'pqvolt init' first")
	}

	// Check if orgs directory exists
	if !vault.FileExists(homePaths.Orgs) {
		return "", fmt.Errorf("vault not found. Run 'pqvolt init' first")
	}

	// Scan for vaults in ~/.nvolt/orgs/org/repo
	vaultPath, err := findGlobalVault(homePaths.Orgs)
	if err != nil {
		return "", fmt.Errorf("vault not found. Run 'pqvolt init' first")
	}

	return vaultPath, nil
}

// ProjectResolvedInfo contains resolved project information for composition
type ProjectResolvedInfo struct {
	ProjectName string // The project name used for vault paths (empty for local mode)
	VaultPath   string // The vault path (either local .nvolt or global ~/.nvolt/orgs/org/repo)
	DisplayName string // The display name for UI messages
	Local       bool   // the cwd's project vault (./.nvolt), loaded as the base layer
}

// resolveProjects resolves a list of project names into their vault paths
// If no projects are provided, it auto-detects the current project
func resolveProjects(projectNames []string) ([]ProjectResolvedInfo, error) {
	var result []ProjectResolvedInfo

	// Always check for local .nvolt first
	// (never the config home: run from $HOME, ./.nvolt is ~/.nvolt)
	localPath, hasLocal := vault.FindLocalVault()

	if hasLocal {
		if err := vault.CheckVaultLinks(localPath); err != nil {
			return nil, err
		}
		// Local mode available - add it as base layer
		result = append(result, ProjectResolvedInfo{
			ProjectName: "",
			VaultPath:   localPath,
			DisplayName: "(local)",
			Local:       true,
		})
	}

	// If no projects specified
	if len(projectNames) == 0 {
		// If we have local, we're done
		if hasLocal {
			return result, nil
		}

		// No local - auto-detect project name from current directory
		cwd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("failed to get current directory: %w", err)
		}

		detectedProject, _, err := config.GetProjectName(cwd, "")
		if err != nil {
			return nil, fmt.Errorf("failed to detect project name. Use -p flag to specify: %w", err)
		}

		// Find global vault
		vaultPath, err := findVaultPath()
		if err != nil {
			return nil, err
		}

		result = append(result, ProjectResolvedInfo{
			ProjectName: detectedProject,
			VaultPath:   vaultPath,
			DisplayName: detectedProject,
		})
		return result, nil
	}

	// Projects specified - add them all from global mode
	// (on top of local if it exists). A named project lives in an org
	// vault: with a local vault in the cwd, findVaultPath would answer the
	// local one, whose layout has no projects; it stays the fallback when
	// there is no org vault.
	vaultPath, err := findOrgVaultPath()
	if err != nil {
		vaultPath, err = findVaultPath()
	}
	if err != nil {
		return nil, fmt.Errorf("failed to find global vault: %w", err)
	}

	for _, projectName := range projectNames {
		result = append(result, ProjectResolvedInfo{
			ProjectName: projectName,
			VaultPath:   vaultPath,
			DisplayName: projectName,
		})
	}

	return result, nil
}

// findOrgVaultPath finds the org vault under ~/.nvolt/orgs (not the cwd's
// local vault).
func findOrgVaultPath() (string, error) {
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		return "", err
	}
	p, err := findGlobalVault(homePaths.Orgs)
	if err != nil {
		return "", err
	}
	if err := vault.CheckVaultLinks(p); err != nil {
		return "", err
	}
	return p, nil
}

// findGlobalVault searches for a vault in ~/.nvolt/orgs/
// Returns the first valid repo root found in the structure: ~/.nvolt/orgs/org/repo
// In global mode, the repo root contains machines/ directory at the top level
func findGlobalVault(orgsDir string) (string, error) {
	// List all org directories in ~/.nvolt/orgs
	orgDirs, err := vault.ListDirs(orgsDir)
	if err != nil {
		return "", fmt.Errorf("no global vaults found")
	}

	// Scan each org directory for repos
	for _, orgDir := range orgDirs {
		repoDirs, err := vault.ListDirs(orgDir)
		if err != nil {
			continue
		}

		// Check each repo for a machines/ directory (global mode indicator)
		for _, repoDir := range repoDirs {
			machinesPath := filepath.Join(repoDir, vault.MachinesDir)
			if vault.FileExists(machinesPath) {
				// This is a valid global vault
				return repoDir, nil
			}
		}
	}

	return "", fmt.Errorf("no global vaults found")
}

func init() {
	machineCmd.AddCommand(machineAddCmd)
	machineCmd.AddCommand(machineRmCmd)
	machineCmd.AddCommand(machineListCmd)
	machineCmd.AddCommand(machineGrantCmd)
	machineCmd.AddCommand(machineVouchCmd)

	machineRmCmd.Flags().BoolVar(&machineRmNoRotate, "no-rotate", false, "Remove without rotating the master keys (records a pending rotation)")
	machineRmCmd.Flags().BoolVar(&machineRmForce, "force", false, "Also remove the last machines that can open an environment (its secrets become unreadable)")

	// --pubkey/--pkcs11 let `machine add` register an existing public key
	// instead of generating a software one; mutually exclusive (enforced in
	// machineAddPublicKey).
	machineAddCmd.Flags().StringVar(&machineAddPubkeyFile, "pubkey", "", "Register this machine from an existing public key PEM file, instead of generating one")
	machineAddCmd.Flags().BoolVar(&machineAddPKCS11, "pkcs11", false, "Register this machine from an existing PKCS#11 token key's public key")
	machineAddCmd.Flags().StringVar(&machineAddPKCS11Module, "pkcs11-module", "", "Path to PKCS#11 module (.so); autodetected if omitted")
	machineAddCmd.Flags().StringVar(&machineAddPKCS11URI, "pkcs11-uri", "", "PKCS#11 URI of the RSA key to register; omit on a terminal to pick interactively")

	// Add flags to grant command
	machineGrantCmd.Flags().StringP("env", "e", "default", "Environment name")
	machineGrantCmd.Flags().StringP("project", "p", "", "Project name (auto-detected if not specified)")
	machineGrantCmd.Flags().StringVar(&machineGrantFingerprint, "fingerprint", "",
		"The machine code the device shows (`pqvolt machine show`); compared instead of asked, a mismatch grants nothing")
	machineGrantCmd.Flags().Bool("yes", false, "Signed vaults: vouch for a new machine (or re-admit with --readmit) without asking; vouching still needs --fingerprint or a terminal")
	machineGrantCmd.Flags().Bool("readmit", false, "Signed vaults: re-admit a removed machine (writes a re-admission record) and grant it")

	rootCmd.AddCommand(machineCmd)
}

// firstLine is s up to its first newline (git errors append their whole
// output).
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
