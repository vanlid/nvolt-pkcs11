package cli

import (
	"fmt"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

// EnsureMachineInitialized ensures the machine is initialized with keypair and name
// Prompts for custom machine name if this is the first initialization
func EnsureMachineInitialized() error {
	// Check if machine is already initialized
	initialized, err := vault.IsMachineInitialized()
	if err != nil {
		return err
	}

	if initialized {
		return nil
	}

	// First time setup - prompt for machine name
	ui.Info("")
	ui.Info(ui.Gold("⚙️  First-time Machine Setup"))
	ui.Info("This machine needs to be initialized before using pqvolt.")
	ui.Info("")

	customName, err := ui.PromptMachineName()
	if err != nil {
		return err
	}

	// Initialize machine with custom name (or empty for auto-generated)
	machineInfo, err := vault.InitializeMachine(customName)
	if err != nil {
		return err
	}

	ui.Success("Machine initialized successfully")
	ui.Info(ui.Cyan("Machine ID: ") + ui.Bold(machineInfo.ID))
	ui.Info("")

	return nil
}

// pkcs11Name is both the machine-info key_source.source value for a
// hardware-token-backed identity and the `pqvolt pkcs11` subcommand name.
const pkcs11Name = "pkcs11"

// pkcs11InitAction enumerates how init/join should treat this machine's
// existing identity (if any) when --pkcs11 is requested.
type pkcs11InitAction int

const (
	// pkcs11ActionEnroll: no identity yet — enroll the on-card key now.
	pkcs11ActionEnroll pkcs11InitAction = iota
	// pkcs11ActionReuse: a PKCS#11 identity already exists — reuse it as-is.
	pkcs11ActionReuse
	// pkcs11ActionSoftwareConflict: a software identity exists. We refuse to
	// silently replace it: overwriting would orphan every secret wrapped to the
	// software key (the master key is not re-wrapped). Switching is a deliberate
	// manual step today, and a proper migration flow is future work.
	pkcs11ActionSoftwareConflict
)

// decidePKCS11InitAction mirrors software init's idempotency for the --pkcs11
// path: an already-enrolled PKCS#11 identity is reused, a software identity is
// left untouched (the caller reports a conflict), and anything else enrolls. It
// is pure so the reuse/conflict/enroll policy is testable without a token or a
// terminal. existingSource is machine-info's key_source.source ("pkcs11",
// "software", or "" when unknown/absent).
func decidePKCS11InitAction(initialized bool, existingSource string) pkcs11InitAction {
	if !initialized {
		return pkcs11ActionEnroll
	}
	if existingSource == pkcs11Name {
		return pkcs11ActionReuse
	}
	return pkcs11ActionSoftwareConflict
}

// ensurePKCS11MachineInitialized establishes a PKCS#11-backed identity for
// init/join, mirroring EnsureMachineInitialized's idempotency: re-running init
// on an already-enrolled hardware machine is a no-op that proceeds to vault
// setup, an existing software identity is reported as a conflict (never
// silently replaced), and a first-time run enrolls the on-card key.
func ensurePKCS11MachineInitialized(opts *pkcs11EnrollOpts) error {
	initialized, err := vault.IsMachineInitialized()
	if err != nil {
		return fmt.Errorf("failed to check machine state: %w", err)
	}

	var existingID, existingSource string
	if initialized {
		mi, err := vault.LoadMachineInfo()
		if err != nil {
			return fmt.Errorf("failed to load machine info: %w", err)
		}
		existingID = mi.ID
		if mi.KeySource != nil {
			existingSource = mi.KeySource.Source
		}
	}

	switch decidePKCS11InitAction(initialized, existingSource) {
	case pkcs11ActionReuse:
		ui.Step("Reusing existing PKCS#11-backed machine identity")
		return nil
	case pkcs11ActionSoftwareConflict:
		homePaths, err := vault.GetHomePaths()
		if err != nil {
			return err
		}
		return fmt.Errorf("this machine already has a software identity %q; switching it to a PKCS#11 key isn't supported yet (it would orphan secrets wrapped to the software key). To re-initialize from scratch, remove %s first", existingID, homePaths.MachineInfo)
	default: // pkcs11ActionEnroll
		ui.Step("Enrolling PKCS#11-backed machine identity")
		// Resolve the module/URI LAZILY — only now that a fresh enrollment is
		// actually happening. Doing it here rather than at flag-parse means the
		// reuse path above never triggers a module/token/key prompt for an
		// identity that would be discarded. nil identity: a fresh enrollment can
		// adopt any on-card key (unlike rebind, which pins the wizard to the
		// machine's existing identity key).
		module, uri, err := resolveEnrollTarget(opts.flagModule, opts.flagURI, nil)
		if err != nil {
			return fmt.Errorf("--pkcs11 target resolution failed: %w", err)
		}
		if err := enrollPKCS11Machine(module, uri, opts.pinMode); err != nil {
			return fmt.Errorf("failed to enroll PKCS#11 machine: %w", err)
		}
		return nil
	}
}

var (
	machineInitKeyType       string
	machineInitSecureEnclave bool
	machineInitName          string
	machineInitPrivkey       string
)

// machineInitOpts are the `machine init` flags.
type machineInitOpts struct {
	keyType       string
	keyTypeSet    bool // --key-type given explicitly
	secureEnclave bool
	name          string
	privkey       string // existing key file (OpenSSH: referenced; PEM: installed)
}

var machineInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Create this machine's identity (key pair)",
	Long: `Create this machine's identity without touching any vault.

  pqvolt machine init                                   software RSA key (~/.nvolt/private_key.pem)
  pqvolt machine init --key-type p256 --secure-enclave  macOS: P-256 key in the Secure Enclave
                                                       + ML-KEM-768 seed in the login keychain
  pqvolt machine init --privkey ~/.ssh/id_ed25519       use an existing SSH key (see below)
  pqvolt machine init --privkey key.pem                 use an existing RSA key (PEM, copied
                                                       to ~/.nvolt/private_key.pem)
  pqvolt machine init --pkcs11 [--pkcs11-module M --pkcs11-uri U]
                                                       the key already on a PKCS#11 token (TPM,
                                                       YubiKey, ...): RSA or EC P-256/P-384, as
                                                       the hardware allows; never generated here

--privkey with an OpenSSH private key (ssh-ed25519, ssh-rsa 2048-8192,
ecdsa-sha2-nistp256/384/521): the key file is referenced by path and read on
every use; it is never copied, moved or changed, and the same key is then
used for SSH and the vault. The key type follows the key: ssh-ed25519 ->
x25519, ssh-rsa -> rsa, ecdsa -> p256/p384/p521. A passphrase-protected key
asks for its passphrase (hidden, 3 attempts) whenever pqvolt needs the key,
once per command; NVOLT_SSH_KEY_PASSPHRASE supplies it in CI only (ignored
when stdin is a terminal, never passed on to commands started by run).
FIDO2 keys (sk-ssh-ed25519, sk-ecdsa) are refused: they can only sign; use
'pqvolt machine upgrade --sealer fido2' for a security key instead.
In a v1 vault such a machine is granted without ML-KEM (classical only);
'pqvolt machine upgrade' adds an ML-KEM key (--sealer software works).
If the key file moves: pqvolt rebind --software --privkey <new path>.

The Secure Enclave variant needs the pqvolt-se helper next to pqvolt (make
pqvolt-se; an installed nvolt-se also works) and an unlocked login keychain.
It creates a hybrid machine in one go (key_type p256, pq_sealer keychain);
no 'pqvolt machine upgrade' needed.
Add it to a vault afterwards with 'pqvolt init' / 'pqvolt init --repo org/repo'
and ask a machine with access to grant it.

An existing identity is never replaced.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := pkcs11OptsFromFlags(cmd)
		if err != nil {
			return err
		}
		if opts != nil {
			if cmd.Flags().Changed("key-type") || machineInitSecureEnclave || machineInitName != "" || machineInitPrivkey != "" {
				return fmt.Errorf("--pkcs11 uses the key already on the token (its type picks the scheme); --key-type, --secure-enclave, --name and --privkey do not apply")
			}
			return runMachineInitPKCS11(opts)
		}
		return runMachineInitWith(machineInitOpts{
			keyType:       machineInitKeyType,
			keyTypeSet:    cmd.Flags().Changed("key-type"),
			secureEnclave: machineInitSecureEnclave,
			name:          machineInitName,
			privkey:       machineInitPrivkey,
		})
	},
}

// runMachineInitWith dispatches `machine init`: --privkey imports an
// existing key file, anything else creates a new key (runMachineInit).
func runMachineInitWith(o machineInitOpts) error {
	if o.privkey == "" {
		return runMachineInit(o.keyType, o.secureEnclave, o.name)
	}
	if o.secureEnclave {
		return fmt.Errorf("--privkey and --secure-enclave exclude each other (a Secure Enclave key cannot be imported)")
	}
	if o.keyTypeSet {
		return fmt.Errorf("--key-type cannot be combined with --privkey: the key type follows the key")
	}
	return runMachineInitPrivkey(o.name, o.privkey)
}

// runMachineInitPKCS11 creates this machine's identity from the key already
// on a PKCS#11 token (RSA, or EC P-256/P-384/P-521 as the hardware allows),
// without touching any vault: `pqvolt machine init --pkcs11`. An EC machine
// can then join a v1 vault without an ML-KEM key (classical-only wraps) or
// get one with 'pqvolt machine upgrade'.
func runMachineInitPKCS11(opts *pkcs11EnrollOpts) error {
	initialized, err := vault.IsMachineInitialized()
	if err != nil {
		return err
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return err
	}
	if initialized || vault.FileExists(hp.MachineInfo) {
		return fmt.Errorf("machine already initialized (%s exists); an existing identity is never replaced", hp.MachineInfo)
	}
	module, uri, err := resolveEnrollTarget(opts.flagModule, opts.flagURI, nil)
	if err != nil {
		return fmt.Errorf("--pkcs11 target resolution failed: %w", err)
	}
	return enrollPKCS11Machine(module, uri, opts.pinMode)
}

// runMachineInit creates this machine's identity: a software RSA key, or a
// P-256 Secure Enclave key with its ML-KEM seed in the login keychain.
func runMachineInit(keyType string, secureEnclave bool, name string) error {
	// Before any side effect: the name becomes part of file names.
	if err := vault.ValidateMachineName(name); err != nil {
		return err
	}
	switch keyType {
	case "", "rsa":
		if secureEnclave {
			return fmt.Errorf("--secure-enclave needs --key-type p256 (the Secure Enclave only holds P-256 keys)")
		}
	case "p256":
		if !secureEnclave {
			return fmt.Errorf("--key-type p256 needs --secure-enclave (software P-256 machine keys are not supported)")
		}
	default:
		return fmt.Errorf("unknown --key-type %q (rsa or p256)", keyType)
	}
	initialized, err := vault.IsMachineInitialized()
	if err != nil {
		return err
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return err
	}
	if initialized || vault.FileExists(hp.MachineInfo) {
		return fmt.Errorf("machine already initialized (%s exists); an existing identity is never replaced", hp.MachineInfo)
	}

	if keyType == "p256" {
		ui.Step("Creating a P-256 key in the Secure Enclave and an ML-KEM-768 seed in the login keychain")
		mi, err := keyprovider.InitSecureEnclaveMachine(name)
		if err != nil {
			return err
		}
		blob, _ := keyprovider.SEBlobPath(mi.ID)
		ui.Success("Machine initialized (Secure Enclave, hybrid)")
		ui.PrintKeyValue("  Machine ID", mi.ID)
		ui.PrintKeyValue("  Key type", "p256 (Secure Enclave)")
		ui.PrintKeyValue("  PQ key", mi.PQ.Fingerprint+" (sealer keychain)")
		ui.Verbose("  Key blob: %s", blob)
		ui.Info("Add it to a vault with 'pqvolt init' (or 'pqvolt init --repo org/repo'), then ask a machine with access to run: pqvolt machine grant %s -e <environment>", mi.ID)
		return nil
	}

	mi, err := vault.InitializeMachine(name)
	if err != nil {
		return err
	}
	ui.Success("Machine initialized")
	ui.PrintKeyValue("  Machine ID", mi.ID)
	return nil
}

func init() {
	machineInitCmd.Flags().StringVar(&machineInitKeyType, "key-type", "rsa", "Classical key type: rsa or p256")
	machineInitCmd.Flags().BoolVar(&machineInitSecureEnclave, "secure-enclave", false, "Keep the P-256 key in the Mac's Secure Enclave (macOS, with --key-type p256)")
	machineInitCmd.Flags().StringVar(&machineInitName, "name", "", "Machine name (default: hostname)")
	machineInitCmd.Flags().StringVar(&machineInitPrivkey, "privkey", "", "Use an existing private key: OpenSSH key (referenced in place, never copied) or RSA PEM")
	addPKCS11EnrollFlags(machineInitCmd)
	machineCmd.AddCommand(machineInitCmd)
}
