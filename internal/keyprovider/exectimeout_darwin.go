package keyprovider

import (
	"context"
	"fmt"
	"time"
)

// helperTimeout bounds one run of security(1) or the Secure Enclave helper
// (rc2 item 25 F: they had none, so a wedged helper hung the command
// forever). Long enough for a Touch ID or keychain-password prompt the user
// answers; a variable so tests can shorten it.
var helperTimeout = 3 * time.Minute

// helperContext returns the context a helper run uses.
func helperContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), helperTimeout)
}

// helperTimeoutError is the error for a run whose context expired.
func helperTimeoutError(name string) error {
	return fmt.Errorf("%s did not finish within %s (unanswered Touch ID / keychain prompt, or a hung helper); it was stopped", name, helperTimeout)
}
