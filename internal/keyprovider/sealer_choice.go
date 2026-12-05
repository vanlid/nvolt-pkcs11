package keyprovider

// Sealer choice by capability (rc2 item 24 E). `machine upgrade --sealer
// auto` used to pick from the module name only and then fail on a token that
// cannot hold AES-GCM secret keys (PIV and OpenPGP cards: they hold key pairs,
// no secret-key objects). ChooseAutoSealer looks at what the token and the OS
// can do and falls back to fido2 (when available) or the software sealer
// (when the machine has a key file), with one line saying why.

import (
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/types"
)

// Tri is a yes/no/unknown answer.
type Tri int

const (
	TriUnknown Tri = iota
	TriYes
	TriNo
)

// SealerCaps is what the auto choice may use besides the key source.
type SealerCaps struct {
	// FIDO2: --sealer auto may pick the fido2 sealer here: Windows
	// WebAuthn, or on macOS/Linux libfido2 loads, stdin is a terminal (the
	// FIDO2 PIN is asked there) and exactly one FIDO2 key with a PIN is
	// connected (fido2AutoReady).
	FIDO2 bool
	// FIDO2Missing says why it cannot and what to install (for messages;
	// "" gives a generic reason).
	FIDO2Missing string
	// Software: the software sealer can work here (a PKCS#11 machine that
	// references a key file, key_source.path).
	Software bool
	// TokenAESGCM probes whether the machine's token can hold an AES key
	// and do AES-GCM (nil: unknown). Called only when the answer matters.
	TokenAESGCM func() Tri
	// Token is the token label, for the message.
	Token string
}

// ChooseAutoSealer is the --sealer auto choice. note is a one-line message
// for the user when the choice differs from the module's usual sealer ("" if
// not); err when no sealer can work.
func ChooseAutoSealer(src *types.KeySource, caps SealerCaps) (name, note string, err error) {
	if src == nil || src.Source != sourcePKCS11 {
		name, err = AutoSealer(src)
		return name, "", err
	}
	preferred, perr := AutoSealer(src)
	if perr != nil {
		// Any other PKCS#11 module (SoftHSM, an HSM, ykcs11): the token
		// sealer (AES-GCM on the token) when the token can do it.
		preferred = SealerTPM
	}
	probe := func() Tri {
		if caps.TokenAESGCM == nil {
			return TriUnknown
		}
		return caps.TokenAESGCM()
	}
	tok := caps.Token
	if tok == "" {
		tok = "this machine's token"
	} else {
		tok = fmt.Sprintf("token %q", tok)
	}
	switch preferred {
	case SealerTPM:
		aes := probe()
		if aes != TriNo {
			if perr != nil && aes == TriUnknown {
				return "", "", fmt.Errorf("%w (the module does not say whether the token can do AES-GCM)", perr)
			}
			return SealerTPM, "", nil
		}
		return sealerFallback(fmt.Sprintf("%s cannot hold AES-GCM secret keys (PIV/OpenPGP cards cannot)", tok), caps)
	case SealerFIDO2:
		if caps.FIDO2 {
			return SealerFIDO2, "", nil
		}
		if probe() == TriYes {
			return SealerTPM, "the fido2 sealer is not available here (" + fido2MissingReason(caps) + "); sealing the ML-KEM seed with AES-GCM on " + tok + " instead (--sealer tpm)", nil
		}
		return sealerFallback(tok+" cannot hold AES-GCM secret keys", caps)
	}
	return preferred, "", nil
}

// sealerFallback picks fido2, then software, for a token without AES-GCM.
func sealerFallback(reason string, caps SealerCaps) (name, note string, err error) {
	switch {
	case caps.FIDO2:
		return SealerFIDO2, reason + ": sealing the ML-KEM seed with fido2 (YubiKey FIDO2) instead", nil
	case caps.Software:
		return SealerSoftware, reason + ": sealing the ML-KEM seed with the software sealer (your key file) instead", nil
	}
	return "", "", fmt.Errorf("%s, the fido2 sealer is not available here (%s), and the software sealer needs a key file, "+
		"which this PKCS#11 machine does not have: this machine stays v1 (keep the vault policy at v1) or use another machine", reason, fido2MissingReason(caps))
}

func fido2MissingReason(caps SealerCaps) string {
	if caps.FIDO2Missing != "" {
		return caps.FIDO2Missing
	}
	return "it needs Windows WebAuthn, or libfido2 on macOS/Linux"
}

// fido2AutoFn is fido2AutoReady (may --sealer auto pick fido2 here?), a
// variable so tests do not depend on libfido2, a terminal or a key.
var fido2AutoFn = fido2AutoReady

// SetFIDO2AvailableForTest makes DefaultSealerCaps see the fido2 sealer as
// usable by --sealer auto (err nil) or not (err says why) in tests of other
// packages.
func SetFIDO2AvailableForTest(err error) (restore func()) {
	old := fido2AutoFn
	fido2AutoFn = func() error { return err }
	return func() { fido2AutoFn = old }
}

// FIDO2Available reports whether the fido2 sealer exists on this computer:
// Windows (webauthn.dll), or macOS/Linux with libfido2 loadable. The error
// says what is missing and how to install it. It touches no device. An
// explicit --sealer fido2 needs only this; --sealer auto also needs
// fido2AutoReady.
func FIDO2Available() error { return fido2Available() }

// DefaultSealerCaps fills the OS/key-file part of SealerCaps for src (the
// token probe is the caller's: it needs the PKCS#11 build). For a PKCS#11
// machine the software sealer counts only with a referenced key file
// (key_source.path, an SSH key kept after rebind --pkcs11): a leftover
// ~/.nvolt/private_key.pem is not this machine's key and is never used.
func DefaultSealerCaps(src *types.KeySource) SealerCaps {
	caps := SealerCaps{FIDO2: true}
	if err := fido2AutoFn(); err != nil {
		caps.FIDO2 = false
		caps.FIDO2Missing = fido2MissingText(err)
	}
	if src != nil {
		caps.Token = sealerTokenLabel(src.URI)
		caps.Software = src.Path != ""
	}
	return caps
}

// fido2MissingText is the reason in err without a fallbackError's sealer
// suggestion (the auto choice adds its own).
func fido2MissingText(err error) string {
	var fe *fallbackError
	if errors.As(err, &fe) {
		return fe.reason
	}
	return err.Error()
}
