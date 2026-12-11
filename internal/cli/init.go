package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize pqvolt vault and machine keys",
	Long: `Initialize a new pqvolt vault and generate machine keypair if needed.

Local mode (current directory):
  pqvolt init

Global mode (dedicated GitHub repo):
  pqvolt init --repo org/repo

This command will:
- Generate an RSA/Ed25519 keypair for this machine (if not exists)
- Create .nvolt/ directory structure
- Clone the repo (if --repo provided) into ~/.nvolt/orgs/`,
	RunE: func(cmd *cobra.Command, args []string) error {
		repo, _ := cmd.Flags().GetString("repo")

		opts, err := pkcs11OptsFromFlags(cmd)
		if err != nil {
			return err
		}

		return runInit(repo, opts, initOptsFromFlags(cmd))
	},
}

// initOpts are init/join's signed-vault options (release 1.0.25.3).
type initOpts struct {
	unsigned bool   // --unsigned: create an unsigned, upstream-compatible vault
	vaultID  string // --vault-id: the signed vault ID a script expects
}

// addSignedInitFlags registers --unsigned and --vault-id on init and join.
func addSignedInitFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("unsigned", false, "Create an unsigned, upstream-compatible vault (no signatures)")
	cmd.Flags().String("vault-id", "", "Expected vault ID of a signed vault (scripts)")
}

func initOptsFromFlags(cmd *cobra.Command) initOpts {
	unsigned, _ := cmd.Flags().GetBool("unsigned")
	id, _ := cmd.Flags().GetString("vault-id")
	return initOpts{unsigned: unsigned, vaultID: id}
}

// errUnsignedExisting: --unsigned names the format of a new vault only.
var errUnsignedExisting = errors.New("--unsigned only applies when a new vault is created; this vault already exists")

// errVaultIDNewVault: --vault-id expects to join a signed vault, but there is
// none here yet (a script must not create a new vault instead).
var errVaultIDUnsigned = errors.New("--vault-id: this vault is not signed (refusing: a script that expects a signed vault must not join an unsigned one)")

// errVaultIDNewVault: --vault-id expects to join a signed vault, but there is
// none here yet (a script must not create a new vault instead).
var errVaultIDNewVault = errors.New("--vault-id: there is no vault here yet to check it against (create one without --vault-id)")

// ensurePQForSigning gives this machine a post-quantum key through the
// `machine upgrade` path when it has none (signed vaults need one).
func ensurePQForSigning(mi *types.MachineInfo) (*types.MachineInfo, error) {
	if mi.PQ != nil {
		return mi, nil
	}
	ui.Info("Adding a post-quantum key to this machine (signed vaults need one)")
	if err := runMachineUpgradeOpts("", false, true); err != nil {
		return nil, fmt.Errorf("%w\n  (%v)", keyprovider.ErrNoPQForSigning, err)
	}
	up, err := vault.LoadMachineInfo()
	if err != nil {
		return nil, fmt.Errorf("failed to load machine info: %w", err)
	}
	if up.PQ == nil {
		return nil, keyprovider.ErrNoPQForSigning
	}
	return up, nil
}

// signingIdentity makes sure this machine can sign: a pq key (added when
// missing) and a signing block. keys opens the signer later.
func signingIdentity(mi *types.MachineInfo) (*types.MachineInfo, error) {
	mi, err := ensurePQForSigning(mi)
	if err != nil {
		return nil, err
	}
	if _, err := keyprovider.EnsureSigningInfo(mi); err != nil {
		return nil, err
	}
	return mi, nil
}

// createSignedVault writes a new signed vault at vaultPath (vaultops
// InitSigned: throwaway root, genesis with this machine only) and pins its
// vault ID in this machine's trust store.
func createSignedVault(vaultPath string, mi *types.MachineInfo, keys *machineKeys) (string, error) {
	signer, err := keys.signer()
	if err != nil {
		return "", err
	}
	layout := members.LayoutProject
	if vault.IsGlobalMode(vaultPath) {
		layout = members.LayoutOrg
	}
	first := vault.PublicMachineInfo(mi)
	first.Signing = mi.Signing
	id, ch, err := vaultops.InitSigned(coreVaultFor(vaultPath, signedProject(vaultPath, "")), layout, first, signer)
	if err != nil {
		return "", err
	}
	if err := vaultops.Apply(ch); err != nil {
		return "", err // Apply restores what it wrote
	}
	if err := pinVaultID(vaultPath, id); err != nil {
		// Review B-L3: no signed vault without this machine's pin. Every
		// file Apply wrote is new (a fresh vault): remove them again.
		var left []string
		for _, w := range ch.Writes {
			if w.Remove {
				continue
			}
			if rerr := os.Remove(w.Path); rerr != nil && !os.IsNotExist(rerr) {
				left = append(left, w.Path)
			}
		}
		if len(left) > 0 {
			return "", fmt.Errorf("pinning the new vault ID failed: %w (could not remove %s; delete them before running init again)", err, strings.Join(left, ", "))
		}
		return "", fmt.Errorf("pinning the new vault ID failed, nothing was created: %w", err)
	}
	return id, nil
}

// forgetPin removes the trust file of vaultPath (a vault this run created
// and then rolled back).
func forgetPin(vaultPath string) {
	if loc, err := vaultLocation(vaultPath); err == nil {
		if tp, err := vault.TrustPath(loc); err == nil {
			_ = os.Remove(tp)
		}
	}
}

func printSignedCreated(id string) {
	ui.Success("%s", fmt.Sprintf("Signed vault created. Vault ID: %s (%s)", sign.ShortVaultID(id), id))
}

// pkcs11EnrollOpts carries the --pkcs11 enrollment parameters for init/join.
// A nil *pkcs11EnrollOpts means --pkcs11 was not set (default software path).
//
// It holds the RAW, UNRESOLVED flag values. Module/URI resolution
// (resolveEnrollTarget, which may prompt for a module/token/key) is deferred to
// ensurePKCS11MachineInitialized's enroll branch: re-running init/join on an
// already-enrolled machine reuses the existing identity WITHOUT resolving —
// otherwise the user was asked to pick a module that is never used.
type pkcs11EnrollOpts struct {
	flagModule string
	flagURI    string
	pinMode    string
}

// addPKCS11EnrollFlags registers the shared --pkcs11/--pkcs11-module/
// --pkcs11-uri/--pkcs11-pin-mode flags on init and join. The flag names
// deliberately match the `pqvolt pkcs11` subcommands so a given option reads
// the same on every command.
// There is intentionally no --force here: re-running init on an already-enrolled
// PKCS#11 machine is idempotent, and replacing a software identity with a
// hardware one (or vice versa) is done explicitly via `pqvolt rebind --pkcs11`.
func addPKCS11EnrollFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("pkcs11", false, "Back this machine's identity with a PKCS#11 token instead of a software keypair")
	cmd.Flags().String("pkcs11-module", "", "Path to PKCS#11 module (.so) (with --pkcs11); autodetected if omitted")
	cmd.Flags().String("pkcs11-uri", "", "PKCS#11 URI of the key to enroll: RSA or EC, the key already on the token (with --pkcs11)")
	cmd.Flags().String("pkcs11-pin-mode", "prompt", "How to obtain the PIN: prompt, env, or none (with --pkcs11)")
}

// pkcs11OptsFromFlags returns the enrollment options when --pkcs11 is set, or
// nil when it is not (unchanged software init/join). It only CAPTURES the raw
// flag values; it deliberately does NOT resolve the module/URI here. Resolution
// (which can prompt for a module/token/key) is deferred to
// ensurePKCS11MachineInitialized and runs only when a fresh enrollment is
// actually needed — so re-running init/join on an already-enrolled machine
// reuses the existing identity without ever prompting.
func pkcs11OptsFromFlags(cmd *cobra.Command) (*pkcs11EnrollOpts, error) {
	usePKCS11, _ := cmd.Flags().GetBool("pkcs11")
	if !usePKCS11 {
		return nil, nil
	}
	flagModule, _ := cmd.Flags().GetString("pkcs11-module")
	flagURI, _ := cmd.Flags().GetString("pkcs11-uri")
	pinMode, _ := cmd.Flags().GetString("pkcs11-pin-mode")
	return &pkcs11EnrollOpts{flagModule: flagModule, flagURI: flagURI, pinMode: pinMode}, nil
}

func runInit(repoSpec string, pkcs11Opts *pkcs11EnrollOpts, opts initOpts) error {
	ui.PrintBanner("Initializing pqvolt vault...")

	// Local mode puts the vault in ./.nvolt: refuse before anything is
	// created when that is the config home (init/join run in $HOME).
	if repoSpec == "" {
		if err := refuseConfigHomeAsLocalVault(); err != nil {
			return err
		}
	}

	// Step 1: Establish this machine's identity.
	//
	// --pkcs11 enrolls the on-card key as the identity (writing machine-info.json
	// with NO software private key on disk). This must NOT fall through to
	// EnsureMachineInitialized: that path keys off IsMachineInitialized(), which
	// requires a software private_key.pem — absent by design for a hardware-backed
	// machine — and would wrongly re-prompt to generate a software keypair.
	// The default (software) path is unchanged.
	//
	// A fresh --pkcs11 enrollment stays pending (nothing named or saved)
	// until the vault step has checked whether the vault already lists the
	// key (settleIdentity): then that identity is adopted and its ID is the
	// only one printed, and a refused adoption leaves nothing behind.
	var pending *pendingMachine
	if pkcs11Opts != nil {
		var err error
		if pending, err = ensurePKCS11MachineInitialized(pkcs11Opts); err != nil {
			return err
		}
	} else {
		ui.Step("Checking machine keypair")
		if err := EnsureMachineInitialized(); err != nil {
			return fmt.Errorf("failed to initialize machine: %w", err)
		}
	}

	if pending == nil {
		machineInfo, err := vault.LoadMachineInfo()
		if err != nil {
			return fmt.Errorf("failed to load machine info: %w", err)
		}
		printMachineReady(machineInfo)
	}

	// Step 2: Determine mode (Local or Global) and initialize vault
	if repoSpec != "" {
		return initGlobalMode(repoSpec, pending, opts)
	}

	return initLocalModeFor(pending, opts)
}

// refuseConfigHomeAsLocalVault refuses local-mode init/join when ./.nvolt is
// a config home (rc2 home .nvolt finding): the vault would be written into
// ~/.nvolt itself.
func refuseConfigHomeAsLocalVault() error {
	local, err := vault.GetLocalVaultPath()
	if err != nil {
		return fmt.Errorf("failed to get local vault path: %w", err)
	}
	if vault.IsConfigHomeDir(local) {
		return fmt.Errorf("%s is pqvolt's configuration directory, not a project vault; run this in a project directory, or use a shared vault: pqvolt join org/repo", local)
	}
	return nil
}

// initLocalMode runs local-mode init/join for this machine's existing
// identity.
func initLocalMode() error { return initLocalModeFor(nil, initOpts{}) }

// initLocalModeFor is local-mode init/join; pending is a fresh enrollment
// still to be settled against the vault (nil: the existing identity).
func initLocalModeFor(pending *pendingMachine, opts initOpts) (err error) {
	settled := pending == nil
	defer func() {
		if err != nil && !settled {
			pending.discard()
		}
	}()
	ui.PrintModeInfo("Local")

	if err := refuseConfigHomeAsLocalVault(); err != nil {
		return err
	}
	vaultPath, err := vault.GetLocalVaultPath()
	if err != nil {
		return fmt.Errorf("failed to get local vault path: %w", err)
	}

	// Check if vault already exists
	vaultExists := vault.IsVaultInitialized(vaultPath)
	if vaultExists {
		if opts.unsigned {
			return errUnsignedExisting
		}
		ui.Success("Vault already initialized")
		ui.Substep(ui.Gray(vaultPath))

		sc, err := openSignedWith(vaultPath, "", opts.vaultID)
		if err != nil {
			return err
		}
		if sc != nil {
			defer sc.close()
			return joinSigned(sc, pending, "", &settled)
		}
		if opts.vaultID != "" {
			return errVaultIDUnsigned
		}

		// Check if current machine is already in the vault
		paths := vault.GetVaultPaths(vaultPath, "")
		machineInfo, _, err := settleIdentity(paths, pending, true)
		if err != nil {
			return err
		}
		settled = true
		machinePath := paths.GetMachineInfoPath(machineInfo.ID)
		if vault.FileExists(machinePath) {
			ui.Success("Machine already registered in vault")
		} else {
			// Add current machine to existing vault
			if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
				return fmt.Errorf("failed to add machine to vault: %w", err)
			}
			ui.Success("Machine added to vault")
		}

		ui.Section("Next steps:")
		ui.PrintBasicUsage()
		return nil
	}

	if opts.vaultID != "" {
		return errVaultIDNewVault
	}
	// A new vault knows no key: a pending enrollment is a new identity.
	machineInfo, _, err := settleIdentity(nil, pending, true)
	if err != nil {
		return err
	}
	settled = true

	if !opts.unsigned {
		// Signed by default (release 1.0.25.3); --unsigned keeps the
		// upstream-compatible format below.
		mi, err := signingIdentity(machineInfo)
		if err != nil {
			return err
		}
		keys := newMachineKeys()
		defer keys.close()
		ui.Step("Creating signed vault")
		if err := vault.InitializeVaultDirectory(vaultPath); err != nil {
			_ = os.RemoveAll(vaultPath) // did not exist before this run
			return fmt.Errorf("failed to initialize vault directory: %w", err)
		}
		id, err := createSignedVault(vaultPath, mi, keys)
		if err != nil {
			// Review B-L3: the directory did not exist before this run;
			// left behind, the next init would take it for an existing
			// vault and continue unsigned.
			if rerr := os.RemoveAll(vaultPath); rerr != nil {
				return fmt.Errorf("%w (could not remove %s: %v; delete it before running init again)", err, vaultPath, rerr)
			}
			return err
		}
		printSignedCreated(id)
		ui.Substep(ui.Gray(vaultPath))
		ui.Section("Next steps:")
		ui.PrintBasicUsage()
		return nil
	}

	// Initialize vault directory
	ui.Step("Creating vault directory")
	if err := vault.InitializeVaultDirectory(vaultPath); err != nil {
		return fmt.Errorf("failed to initialize vault directory: %w", err)
	}

	// Add current machine to vault
	paths := vault.GetVaultPaths(vaultPath, "")
	if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
		return fmt.Errorf("failed to add machine to vault: %w", err)
	}

	ui.Success("Vault initialized")
	ui.Substep(ui.Gray(vaultPath))
	ui.Section("Next steps:")
	ui.PrintBasicUsage()

	return nil
}

// initGlobalMode is global-mode init/join; pending is a fresh enrollment
// still to be settled against the vault (nil: the existing identity).
func initGlobalMode(repoSpec string, pending *pendingMachine, opts initOpts) (err error) {
	settled := pending == nil
	var cloned string   // the clone this run made, removed with a pending identity
	signedPath := false // a signed-vault step failed: a fresh clone is removed too
	defer func() {
		if err != nil && !settled {
			if cloned != "" {
				pending.discard(cloned)
			} else {
				pending.discard()
			}
		} else if err != nil && signedPath && cloned != "" {
			_ = os.RemoveAll(cloned)
		}
	}()
	ui.PrintModeInfo("Global")

	// Check if git is available
	if !git.IsGitAvailable() {
		return fmt.Errorf("git is not available in PATH")
	}

	// Parse repository
	org, repo, err := git.GetRepoPath(repoSpec)
	if err != nil {
		return err
	}

	ui.PrintDetected("Repository", fmt.Sprintf("%s/%s", org, repo))

	// Get home paths
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		return err
	}

	// Determine repo root path (no .nvolt subdirectory in global mode)
	repoPath := filepath.Join(homePaths.Orgs, org, repo)

	// Check if repository already exists
	repoExists := git.IsGitRepo(repoPath)
	if repoExists {
		ui.Success("Repository already cloned")
		ui.Substep(ui.Gray(repoPath))

		// Signed vaults (release 1.0.25.3): a new vault is signed unless
		// --unsigned; an existing signed vault is joined after its vault ID
		// is confirmed.
		if handled, serr := globalSigned(repoPath, opts, pending, &settled, &signedPath); handled || serr != nil {
			return serr
		}

		// Check if machines directory exists
		machinesDir := filepath.Join(repoPath, vault.MachinesDir)
		if !vault.FileExists(machinesDir) {
			// Initialize machines directory
			if err := os.MkdirAll(machinesDir, vault.DirPerm); err != nil {
				return fmt.Errorf("failed to create machines directory: %w", err)
			}
		}

		// Check if current machine is already registered (or registered
		// under another ID with this same key: adopt that identity)
		machineInfo, _, err := settleIdentity(vault.GetVaultPaths(repoPath, ""), pending, false)
		if err != nil {
			return err
		}
		settled = true
		machinePath := filepath.Join(machinesDir, fmt.Sprintf("%s.json", machineInfo.ID))
		machineExists := vault.FileExists(machinePath)

		machineAdded := false
		if machineExists {
			ui.Success("Machine already registered in vault")
		} else {
			// Add current machine (use empty project name for machines at root level)
			paths := vault.GetVaultPaths(repoPath, "")
			if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
				return fmt.Errorf("failed to add machine to vault: %w", err)
			}
			machineAdded = true // reported after the commit and push succeeded
		}

		// Commit and push the machine if it is new, and also push a
		// registration an earlier run committed but could not push (an
		// older pqvolt kept the commit when the push was rejected; rc2
		// full test 10.M2): "already registered" alone would leave the
		// vault without this machine until some later push.
		hasChanges, err := git.HasUncommittedChanges(repoPath)
		unpushed, uerr := git.HasUnpushedCommits(repoPath)
		if (err == nil && hasChanges) || (uerr == nil && unpushed) {
			if hasChanges {
				ui.Step("Committing changes to repository")
			} else {
				ui.Step("Pushing local commits the vault does not have yet")
			}
			commitMsg := fmt.Sprintf("Add machine %s to vault", machineInfo.ID)
			if err := git.CommitAndPush(repoPath, commitMsg, "machines"); err != nil {
				return fmt.Errorf("failed to commit and push machine: %w", err)
			}
			ui.Success("Changes committed and pushed")
		}
		if machineAdded {
			ui.Success("Machine added to vault")
		}

		ui.Section("Next steps:")
		ui.PrintGlobalUsage()
		return nil
	}

	// Clone repository
	repoURL, err := git.ParseRepoURL(repoSpec)
	if err != nil {
		return err
	}

	ui.Step("Cloning repository")
	if !vault.FileExists(repoPath) {
		cloned = repoPath
	}
	if err := git.Clone(repoURL, repoPath); err != nil {
		return fmt.Errorf("failed to clone repository: %w", err)
	}

	ui.Success("Repository cloned")
	ui.Substep(ui.Gray(repoPath))

	if handled, serr := globalSigned(repoPath, opts, pending, &settled, &signedPath); handled || serr != nil {
		return serr
	}

	// Initialize machines directory at repo root
	machinesDir := filepath.Join(repoPath, vault.MachinesDir)
	if err := os.MkdirAll(machinesDir, vault.DirPerm); err != nil {
		return fmt.Errorf("failed to create machines directory: %w", err)
	}

	// Add current machine to vault (use empty project name for machines at
	// root level), unless the vault already lists this key under another ID
	// (same hardware key on a new computer): then adopt that identity.
	paths := vault.GetVaultPaths(repoPath, "")
	machineInfo, adopted, err := settleIdentity(paths, pending, false)
	if err != nil {
		return err
	}
	settled = true
	if adopted || vault.FileExists(paths.GetMachineInfoPath(machineInfo.ID)) {
		ui.Success("Machine already registered in vault")
		ui.Success("Global vault joined")
		ui.Section("Next steps:")
		ui.PrintGlobalUsage()
		return nil
	}
	if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
		return fmt.Errorf("failed to add machine to vault: %w", err)
	}

	// Commit and push the machine's public key to repository
	ui.Step("Committing machine to repository")
	commitMsg := fmt.Sprintf("Add machine %s to vault", machineInfo.ID)
	if err := git.CommitAndPush(repoPath, commitMsg, "machines"); err != nil {
		return fmt.Errorf("failed to commit and push machine: %w", err)
	}
	ui.Success("Machine committed and pushed")

	ui.Success("Global vault initialized")
	ui.Section("Next steps:")
	ui.PrintGlobalUsage()

	return nil
}

// globalSigned is global-mode init/join for signed vaults: a new vault (no
// machine files, no genesis) is created signed unless --unsigned; an
// existing signed vault is joined (joinSignedGlobal). handled false: the
// unsigned code path continues (an existing unsigned vault, or --unsigned).
func globalSigned(repoPath string, opts initOpts, pending *pendingMachine, settled, signedPath *bool) (handled bool, err error) {
	paths := vault.GetVaultPaths(repoPath, "")
	ms, err := vault.ListMachines(paths)
	if err != nil && isSignedVault(repoPath) {
		return true, err
	}
	signed := isSignedVault(repoPath)
	newVault := !signed && len(ms) == 0
	switch {
	case opts.unsigned && !newVault:
		return true, errUnsignedExisting
	case signed:
		*signedPath = true
		// Verify the vault as the remote has it now.
		if err := git.SafePull(repoPath); err != nil {
			return true, fmt.Errorf("failed to pull latest changes: %w", err)
		}
		sc, err := openSignedWith(repoPath, "", opts.vaultID)
		if err != nil {
			return true, err
		}
		defer sc.close()
		return true, joinSigned(sc, pending, repoPath, settled)
	case opts.vaultID != "" && newVault:
		*signedPath = true
		return true, errVaultIDNewVault
	case opts.vaultID != "":
		return true, errVaultIDUnsigned
	case newVault && !opts.unsigned:
		*signedPath = true
		return true, createSignedGlobal(repoPath, pending, settled)
	}
	// Unsigned path: still check that this location was never pinned as
	// signed (no silent downgrade).
	if _, err := openSigned(repoPath, ""); err != nil {
		return true, err
	}
	return false, nil
}

// joinSigned registers this machine in a signed vault whose ID was just
// confirmed (sc): a pq key and signing block (added when missing), then its
// self-signed machine file (vault.PublishMachineSigned). The machine is not
// a member until a member grants (which vouches) or vouches for it. repoPath
// is the org clone ("" for a project vault): committed and pushed.
func joinSigned(sc *signedCtx, pending *pendingMachine, repoPath string, settled *bool) (err error) {
	paths := vault.GetVaultPaths(sc.vaultPath, "")
	machineInfo, _, err := settleIdentity(paths, pending, repoPath == "")
	if err != nil {
		return err
	}
	*settled = true
	mi, err := signingIdentity(machineInfo)
	if err != nil {
		return err
	}
	var cp *git.Checkpoint
	if repoPath != "" {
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
	published, err := publishOwnMachine(sc, mi)
	if err != nil {
		return err
	}
	if repoPath != "" {
		unpushed, _ := git.HasUnpushedCommits(repoPath)
		if published || unpushed {
			ui.Step("Committing machine to repository")
			if err := git.CommitAndPush(repoPath, fmt.Sprintf("Add machine %s to vault", mi.ID), vault.MachinesDir); err != nil {
				return fmt.Errorf("failed to commit and push machine: %w", err)
			}
			ui.Success("Machine committed and pushed")
		}
	}
	if err := sc.commit(); err != nil {
		return err
	}
	if published {
		ui.Success("Machine added to vault")
	} else {
		ui.Success("Machine already registered in vault")
	}
	ui.Info("%s", fmt.Sprintf("Signed vault %s (%s)", sign.ShortVaultID(sc.sv.VaultID), sc.sv.VaultID))
	switch sc.sv.State.StatusOf(mi.ID) {
	case members.StatusMember:
	case members.StatusPending:
		ui.Info("%s", fmt.Sprintf("Ask a member to vouch for this machine: pqvolt machine vouch %s", mi.ID))
	default:
		ui.Info("%s", fmt.Sprintf("Ask a member to grant you: pqvolt machine grant %s -e <env> (this also vouches for this machine)", mi.ID))
	}
	ui.Section("Next steps:")
	if repoPath != "" {
		ui.PrintGlobalUsage()
	} else {
		ui.PrintBasicUsage()
	}
	return nil
}

// publishOwnMachine publishes this machine's self-signed machine file in
// the signed vault sc unless the vault already holds one that verifies with
// this machine's current keys. A member whose vault entry names another
// signing key is refused (that change needs its previous key).
func publishOwnMachine(sc *signedCtx, mi *types.MachineInfo) (bool, error) {
	paths := vault.GetVaultPaths(sc.vaultPath, "")
	if data, err := os.ReadFile(paths.GetMachineInfoPath(mi.ID)); err == nil {
		if m, pub, verr := members.VerifyMachineFile(data, mi.ID, sc.sv.VaultID); verr == nil &&
			members.PublicOf(pub) == mi.Signing.Public && m.PQ != nil && mi.PQ != nil &&
			m.PQ.PublicKey == mi.PQ.PublicKey && m.PublicKey == mi.PublicKey {
			return false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if sc.sv.State.StatusOf(mi.ID) == members.StatusMember {
		if cur, ok := sc.sv.State.KeyOf(mi.ID); ok {
			if own, err := members.PublicFrom(mi.Signing.Public); err != nil || !cur.Equal(own) {
				return false, fmt.Errorf("signed vault: the vault lists another signing key for machine %s than this machine's; refusing to replace it", mi.ID)
			}
		}
	}
	signer, err := sc.keys.signer()
	if err != nil {
		return false, err
	}
	if err := vault.PublishMachineSigned(paths, mi, signer.Key, sc.sv.VaultID); err != nil {
		return false, err
	}
	return true, nil
}

// createSignedGlobal creates a signed org vault in the clone repoPath,
// commits and pushes it ("Create signed vault <SHORT>"). On failure the
// clone is put back and the new pin forgotten.
func createSignedGlobal(repoPath string, pending *pendingMachine, settled *bool) (err error) {
	paths := vault.GetVaultPaths(repoPath, "")
	machineInfo, _, err := settleIdentity(paths, pending, false)
	if err != nil {
		return err
	}
	*settled = true
	mi, err := signingIdentity(machineInfo)
	if err != nil {
		return err
	}
	keys := newMachineKeys()
	defer keys.close()
	cp, cperr := git.NewCheckpoint(repoPath)
	if cperr != nil {
		cp = nil // no commit yet: nothing to roll back to
	}
	pinned := false
	defer func() {
		if err == nil || cp == nil {
			return
		}
		if rerr := cp.Rollback(); rerr != nil {
			err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
		}
		if pinned {
			forgetPin(repoPath)
		}
	}()
	ui.Step("Creating signed vault")
	id, err := createSignedVault(repoPath, mi, keys)
	if err != nil {
		return err
	}
	pinned = true
	ui.Step("Committing the new vault to the repository")
	msg := "Create signed vault " + sign.ShortVaultID(id)
	if err := git.CommitAndPush(repoPath, msg, signedCommitPaths(repoPath, vault.MachinesDir)...); err != nil {
		return fmt.Errorf("failed to commit and push the new vault: %w", err)
	}
	printSignedCreated(id)
	ui.Success("Global vault initialized")
	ui.Section("Next steps:")
	ui.PrintGlobalUsage()
	return nil
}

func init() {
	initCmd.Flags().StringP("repo", "r", "", "GitHub repository (org/repo) for global mode")
	addSignedInitFlags(initCmd)
	addAdoptIdentityFlag(initCmd)
	addPKCS11EnrollFlags(initCmd)
	rootCmd.AddCommand(initCmd)
}
