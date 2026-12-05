package pkcs11

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// rc2 item 24 F: error classification without a token.
func TestCKErrTokenGone(t *testing.T) {
	for _, rv := range []CKRV{CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID} {
		err := ckErr("C_Decrypt", rv)
		if !errors.Is(err, ErrTokenRemoved) || !IsTokenStateError(err) || !strings.HasPrefix(err.Error(), "C_Decrypt: "+rv.String()) {
			t.Errorf("%s: %v", rv, err)
		}
	}
	for _, rv := range []CKRV{CKR_ARGUMENTS_BAD, 0x40 /* CKR_ENCRYPTED_DATA_INVALID */, 0xA0 /* CKR_PIN_INCORRECT */} {
		if err := ckErr("C_Decrypt", rv); IsTokenStateError(err) {
			t.Errorf("%s must stay opaque: %v", rv, err)
		}
	}
	if CKR_DEVICE_REMOVED.String() != "CKR_DEVICE_REMOVED" || CKR_SESSION_CLOSED.String() != "CKR_SESSION_CLOSED" {
		t.Error("new CKR names missing")
	}
	ctx := fmt.Errorf("%w: %w", ErrContextLogin, ckErr("C_Login (context-specific)", 0xA0))
	if !IsTokenStateError(ctx) || !IsTokenStateError(fmt.Errorf("x: %w", ErrAlwaysAuthNoPIN)) {
		t.Error("context-login errors are token state errors")
	}
}

func TestDuplicateLabelErr(t *testing.T) {
	err := duplicateLabelErr("PIV_II", 2)
	if !errors.Is(err, ErrDuplicateTokenLabel) || !strings.Contains(err.Error(), `2 connected tokens are labelled "PIV_II"`) ||
		!strings.Contains(err.Error(), "connect only the one you mean") {
		t.Fatal(err)
	}
}

func TestAlwaysAuthenticateValue(t *testing.T) {
	if !alwaysAuthenticate([]byte{1}, nil) || alwaysAuthenticate([]byte{0}, nil) ||
		alwaysAuthenticate(nil, nil) || alwaysAuthenticate([]byte{1}, errors.New("x")) {
		t.Fatal("alwaysAuthenticate")
	}
}
