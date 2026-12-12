package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// pushSigned is `push` in a signed vault: an existing environment's key is
// unwrapped from this machine's verified wrap; a new environment is
// created (keyinfo/<env>.json and a wrap for this machine only; refused
// when this machine's trust store already knows that environment); every
// secret is encrypted and signed (Signed.PutSecret). One signer load.
func pushSigned(sc *signedCtx, project, env string, secrets map[string]string, dryRun bool) (err error) {
	self := selfID()
	global := vault.IsGlobalMode(sc.vaultPath)
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}

	_, esErr := sc.sv.EnvState(env)
	isNew := errors.Is(esErr, os.ErrNotExist)
	if esErr != nil && !isNew {
		return esErr
	}

	var mk []byte
	var created []vaultops.SignedWrite
	if isNew {
		if mk, err = crypto.GenerateAESKey(); err != nil {
			return fmt.Errorf("failed to generate master key: %w", err)
		}
		if created, err = sc.sv.CreateEnv(env, mk, signer, nil); err != nil {
			crypto.ZeroBytes(mk)
			return err
		}
		if n, _ := envFileCount(sc, env); n > 0 {
			crypto.ZeroBytes(mk)
			return fmt.Errorf("signed vault: environment %s has secrets or wraps but no keyinfo/%s.json; refusing to create it again (restore its keyinfo from git history)", sc.sv.Label(env), env)
		}
		ui.Success("Generated new master key")
	} else {
		if !vault.FileExists(vault.GetVaultPaths(sc.vaultPath, project).GetWrappedKeyPath(env, self)) {
			return fmt.Errorf("no access to %s: the environment already exists but holds no wrap for this machine (%s); ask a machine with access to grant you: pqvolt machine grant %s -e %s", env, self, self, env)
		}
		if mk, err = sc.sv.Unwrap(env, self, ck, pq); err != nil {
			return fmt.Errorf("failed to unwrap master key: %w", err)
		}
		ui.Success("Using existing master key")
	}
	defer crypto.ZeroBytes(mk)

	if dryRun {
		if !isNew {
			for _, k := range keys {
				if _, err := sc.sv.PutSecret(env, k, secrets[k], mk, signer); err != nil {
					return err
				}
				ui.Info(ui.Gray(fmt.Sprintf("  [DRY RUN] Would save secret: %s", k)))
			}
		}
		ui.Info(ui.Gray("\n[DRY RUN] No changes were made"))
		return nil
	}

	var cp *git.Checkpoint
	repoPath := ""
	if global {
		repoPath = vault.GetRepoPathFromVault(sc.vaultPath)
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
		}
	}
	defer func() {
		if err == nil {
			return
		}
		if cp != nil {
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
			return
		}
		for _, w := range created { // new files of a new environment
			_ = os.Remove(w.Path)
		}
	}()

	if isNew {
		// The secrets are signed against the new keyinfo, so it is
		// written first (removed again if anything below fails).
		if err := vaultops.Apply(vaultops.Changes{Writes: created}); err != nil {
			return err
		}
		if err := sc.reopen(); err != nil {
			return err
		}
	}
	ui.Step("%s", fmt.Sprintf("Encrypting %d secrets for environment '%s'", len(secrets), ui.Cyan(env)))
	var ws []vaultops.SignedWrite
	for _, k := range keys {
		w, err := sc.sv.PutSecret(env, k, secrets[k], mk, signer)
		if err != nil {
			return fmt.Errorf("failed to encrypt secret %s: %w", k, err)
		}
		ws = append(ws, w)
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		return err
	}
	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Update secrets for project '%s' environment '%s'", project, env)
		verify := func() error { return verifyWritten(sc, append(append([]vaultops.SignedWrite(nil), created...), ws...)) }
		if err := git.CommitAndPushVerified(repoPath, msg, verify, signedCommitPaths(repoPath, project, vault.MachinesDir)...); err != nil {
			return fmt.Errorf("failed to commit and push changes: %w", err)
		}
		ui.Success("Changes committed and pushed")
	}
	if err := sc.commit(env); err != nil {
		return err
	}
	ui.Success("%s", fmt.Sprintf("Successfully pushed %d secrets", len(secrets)))
	ui.PrintKeyValue("  Environment", ui.Cyan(env))
	ui.PrintKeyValue("  Vault", ui.Gray(sc.vaultPath))
	ui.Section("Secrets encrypted:")
	for _, k := range keys {
		ui.Substep(k)
	}
	return nil
}

// envFileCount counts env's secret and wrap files in sc's project.
func envFileCount(sc *signedCtx, env string) (int, error) {
	n := 0
	for _, dir := range []string{sc.sv.SecretsDir, sc.sv.WrappedKeysDir} {
		ents, err := os.ReadDir(dir + string(os.PathSeparator) + env)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		n += len(ents)
	}
	return n, nil
}
