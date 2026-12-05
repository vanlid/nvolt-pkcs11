package keyprovider

import (
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/types"
)

// Hooks of the legacy TPM token store migration (rc2 item 24 C), set by the
// CLI; see internal/pkcs11/legacy.go.

// MigrationPINChooser, set by the CLI, returns the new-PIN chooser of a
// legacy token store migration for a key source's pin_mode (rc2 item 24 C;
// pkcs11.ChooseMigrationPIN).
var MigrationPINChooser func(pinMode string) func(oldPIN string) (newPIN, note string, err error)

// AfterTokenMigration, set by the CLI, runs once after a legacy token store
// was migrated at a login through acquireToken (the pq key rotation).
var AfterTokenMigration func(src *types.KeySource, m *pkcs11.Migration)

// setMigrationChooser installs the CLI's chooser for pinMode before a login.
func setMigrationChooser(pinMode string) {
	if MigrationPINChooser != nil {
		pkcs11.ChooseMigrationPIN = MigrationPINChooser(pinMode)
	}
}
