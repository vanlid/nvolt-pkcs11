package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/types"
)

// Legacy TPM token store migration, CLI side (rc2 item 24 C). The store is
// migrated at its first successful login (internal/pkcs11/legacy.go):
// backup -> re-key into the TPM-sealed scheme -> new PIN (this file picks it)
// -> for a hybrid machine sealed on the token, a pq keypair rotation (this
// file) -> the first vault decrypt with the migrated token deletes the
// backup (vault.AfterUnwrap).
//
// Global flags (any command can be the one that logs in first):
//
//	--new-pin      ask for a new token PIN (or take NVOLT_PKCS11_NEW_PIN)
//	--keep-pin     keep the PIN, never ask
//	--keep-backup  keep the pre-migration backup (also NVOLT_KEEP_TOKEN_BACKUP=1)
//	--rotate-pq    rotate the pq key without asking (also NVOLT_ROTATE_PQ=1);
//	               required for pin_mode env/none, which never prompt

var (
	migrateNewPIN   bool
	migrateKeepPIN  bool
	keepTokenBackup bool
	rotatePQFlag    bool
)

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVar(&migrateNewPIN, "new-pin", false, "TPM token migration: choose a new token PIN (NVOLT_PKCS11_NEW_PIN for scripts)")
	pf.BoolVar(&migrateKeepPIN, "keep-pin", false, "TPM token migration: keep the current token PIN, do not ask")
	pf.BoolVar(&keepTokenBackup, "keep-backup", false, "TPM token migration: keep the pre-migration backup of the token store (NVOLT_KEEP_TOKEN_BACKUP=1)")
	pf.BoolVar(&rotatePQFlag, "rotate-pq", false, "TPM token migration: rotate this machine's post-quantum key without asking (NVOLT_ROTATE_PQ=1)")

	keyprovider.MigrationPINChooser = migrationPINChooser
	keyprovider.AfterTokenMigration = afterTokenMigration
	vault.AfterUnwrap = finishTokenMigrationBackup
}

func envOn(name string) bool {
	switch strings.ToLower(os.Getenv(name)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func keepBackupWanted() bool { return keepTokenBackup || envOn("NVOLT_KEEP_TOKEN_BACKUP") }
func rotatePQWanted() bool   { return rotatePQFlag || envOn("NVOLT_ROTATE_PQ") }

// readNewPIN is pinentry.ReadNewPIN (a test seam).
var readNewPIN = pinentry.ReadNewPIN

const setPINLater = "To change the token PIN later, run `pqvolt pkcs11 set-pin`."

// migrationPINChooser picks the new PIN during a migration for pin_mode
// mode. Never forced: pin_mode env and none keep the PIN unless --new-pin.
func migrationPINChooser(mode string) func(oldPIN string) (string, string, error) {
	return func(oldPIN string) (string, string, error) {
		envNote := ""
		if mode == "env" {
			envNote = "Set NVOLT_PKCS11_PIN to the new PIN wherever this machine runs pqvolt."
		}
		switch {
		case migrateKeepPIN:
			return oldPIN, setPINLater, nil
		case migrateNewPIN:
			if p := os.Getenv("NVOLT_PKCS11_NEW_PIN"); p != "" {
				if len(p) < pinentry.MinNewPIN || len(p) > pinentry.MaxNewPIN {
					return "", "", fmt.Errorf("NVOLT_PKCS11_NEW_PIN must have %d to %d characters", pinentry.MinNewPIN, pinentry.MaxNewPIN)
				}
				return p, envNote, nil
			}
			p, err := readNewPIN("Choose a new token PIN: ", false)
			if err != nil {
				return "", "", err
			}
			return p, envNote, nil
		case mode != "prompt":
			return oldPIN, "The token PIN is unchanged. Copies of the token store made before this migration keep the old protection, so a new PIN is recommended: `pqvolt pkcs11 set-pin`.", nil
		}
		p, err := readNewPIN("Choose a new token PIN (Enter = keep the current one): ", true)
		if err != nil {
			return "", "", err
		}
		if p == "" {
			return oldPIN, setPINLater, nil
		}
		return p, "", nil
	}
}

// finishTokenMigrationBackup runs after every successful vault decrypt: the
// first one after a migration deletes the pre-migration backup.
func finishTokenMigrationBackup() {
	if !pkcs11.MigrationBackupPending() {
		return
	}
	if err := pkcs11.FinishMigrationBackup(keepBackupWanted(), os.Stderr); err != nil {
		ui.Warning("%s", err.Error())
	}
}

// rotationRunning guards against a rotation starting inside another.
var rotationRunning bool

// rotationWarning is printed before a pq key rotation starts.
func rotationWarning(id string) string {
	return fmt.Sprintf("Rotating the post-quantum key of machine %s: the vault in ./.nvolt and the org vaults under ~/.nvolt/orgs/ get the new key. "+
		"Other vaults this machine is in keep the old key, and this machine loses access there until another machine re-grants it "+
		"(`pqvolt machine grant %s -e <env>`), unless you run the migration from inside that vault first.", id, id)
}

// historyLimit is the honest limit of the rotation (one line).
const historyLimit = "Old wraps in vault git history still open with the old pq key, so secrets that existed before the migration stay readable " +
	"to someone holding an old copy of the token store and the old PIN; run `pqvolt rotate` in those environments to protect future values."

// afterTokenMigration rotates the pq keypair of a hybrid machine whose seed
// is sealed on the migrated token (rc2 item 24 C amendments 3/3c): the old
// seal key and seed would otherwise still open the current wraps with an old
// copy of the token store and the old PIN.
func afterTokenMigration(src *types.KeySource, _ *pkcs11.Migration) {
	if rotationRunning || src == nil || src.PQSealer != keyprovider.SealerTPM {
		return
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil || mi.PQ == nil {
		return
	}
	switch {
	case rotatePQWanted():
		ui.Warning("%s", rotationWarning(mi.ID))
	case src.PinMode == "prompt" && stdinIsTerminal():
		ui.Warning("%s", rotationWarning(mi.ID))
		fmt.Fprint(os.Stderr, "Rotate the post-quantum key now? [Y/n]: ")
		var answer string
		_, _ = fmt.Scanln(&answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "" && a != "y" && a != "yes" {
			ui.Info("%s", "Skipped the post-quantum key rotation; run `pqvolt machine upgrade --rotate-pq` to rotate it later.")
			return
		}
	default:
		ui.Info("%s", fmt.Sprintf("This hybrid machine's post-quantum key was not rotated (pin_mode %s never asks): "+
			"run `pqvolt machine upgrade --rotate-pq`, or repeat the command with --rotate-pq.", src.PinMode))
		return
	}
	if err := rotatePQKey(mi); err != nil {
		ui.Error("%s", fmt.Sprintf("post-quantum key rotation failed: %v", err))
		ui.Info("%s", "The machine keeps working with its current key; run `pqvolt machine upgrade --rotate-pq` to retry.")
		return
	}
	ui.Info("%s", historyLimit)
	// rc2 item 26: a completed rotation already destroyed the old sealing key
	// and seed; leftovers of an unfinished one are offered (never deleted
	// automatically).
	offerForget(mi.ID, true, src.PinMode)
}

// rotatePQKey makes a new pq keypair for the machine (machine upgrade
// --force: new seed, published key and sealed seed, own wraps rewrapped, per
// vault with rollback) and, for the tpm sealer, a new sealing key on the
// token; the old sealing key is destroyed only after every vault took the
// new pq key (a failed run keeps it, so the old seed still opens).
func rotatePQKey(mi *types.MachineInfo) error {
	rotationRunning = true
	defer func() { rotationRunning = false }()
	if mi.KeySource == nil {
		return fmt.Errorf("machine %s has no key source", mi.ID)
	}
	// One rotation at a time per token store (review 3); re-entrant when
	// the migrated login already holds it. Another process may have rotated
	// while we waited: then there is nothing to do.
	unlock, err := pkcs11.LockTokenStore()
	if err != nil {
		return err
	}
	defer unlock()
	if cur, err := vault.LoadMachineInfo(); err == nil && cur.PQ != nil && mi.PQ != nil && cur.PQ.Fingerprint != mi.PQ.Fingerprint {
		ui.Info("%s", "The post-quantum key was rotated by another pqvolt process meanwhile; nothing to do.")
		return nil
	}
	src := *mi.KeySource
	sealer := src.PQSealer
	if err := clearUnpublishedNewSeed(mi, &src); err != nil {
		return err
	}
	if sealer == keyprovider.SealerTPM {
		if err := keyprovider.BeginTPMSealKeyRotation(&src, mi.ID); err != nil {
			return fmt.Errorf("new sealing key: %w", err)
		}
	}
	if err := runMachineUpgrade(sealer, true); err != nil {
		return err
	}
	if sealer == keyprovider.SealerTPM {
		dropOldTPMSealKey(&src, mi.ID)
	}
	return nil
}

// retireOldSealKey is dropOldTPMSealKey (a test seam).
var retireOldSealKey = dropOldTPMSealKey

// dropOldTPMSealKey destroys the previous tpm sealing key after a rotation
// reached every vault (best effort, one line).
func dropOldTPMSealKey(src *types.KeySource, id string) {
	if src == nil || src.PQSealer != keyprovider.SealerTPM {
		return
	}
	done, err := keyprovider.FinishTPMSealKeyRotation(src, id)
	switch {
	case err != nil:
		ui.Warning("%s", fmt.Sprintf("could not destroy the previous sealing key on the token: %v", err))
	case done:
		ui.Info("%s", "Destroyed the previous post-quantum sealing key on the token.")
	}
}

// clearUnpublishedNewSeed removes <id>.sealed.new left by an earlier failed
// rotation when no vault this machine can see lists its key (then nothing
// can need it), so the retry can run; runMachineUpgrade refuses a --force
// run while it exists. A seed some vault lists is kept (and the run refused
// by runMachineUpgrade, with its instructions).
func clearUnpublishedNewSeed(mi *types.MachineInfo, src *types.KeySource) error {
	sealedPath, err := keyprovider.SealedPath(mi.ID)
	if err != nil {
		return err
	}
	newPath := sealedPath + ".new"
	if !vault.FileExists(newPath) {
		return nil
	}
	sealers := &upgradeSealers{machineID: mi.ID, src: *src}
	defer sealers.close()
	st, err := readSealedState(sealers, newPath)
	if err != nil || st.seed == nil {
		return nil // unreadable: leave it to runMachineUpgrade's message
	}
	defer clear(st.seed)
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(st.seed)
	if err != nil {
		return nil
	}
	fp := hybrid.Fingerprint(ek)
	cands, err := candidateVaults()
	if err != nil {
		return err
	}
	for _, v := range cands {
		if m, err := findVaultMachine(v.machinesPaths(), mi.ID); err == nil && m.PQ != nil && m.PQ.Fingerprint == fp {
			return nil
		}
	}
	if err := os.Remove(newPath); err != nil {
		return err
	}
	ui.Info("%s", fmt.Sprintf("Removed %s: the key of an earlier failed rotation, which no vault lists.", newPath))
	return nil
}
