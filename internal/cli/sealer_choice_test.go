package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/pkg/types"
)

// fakeSealer fails Seal with err (nil: succeeds).
type fakeSealer struct{ err error }

func (fakeSealer) Name() string { return "tpm" }
func (f fakeSealer) Seal(seed []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte{}, seed...), nil
}
func (fakeSealer) Unseal(p []byte) ([]byte, error) { return p, nil }

// rc2 item 24 E: --sealer auto test-seals with the token sealer and falls back
// (fido2, then software) when the token cannot do AES-GCM, with one line.
func TestTokenSealFallback(t *testing.T) {
	old := sealerCaps
	t.Cleanup(func() { sealerCaps = old })
	src := &types.KeySource{Source: "pkcs11", Module: "/usr/lib/libsomehsm.so", URI: "pkcs11:token=PIV_II;id=%03"}
	unsupported := keyprovider.TokenSealUnsupportedError("tpm sealer: token cannot generate an AES sealing key")

	sealerCaps = func(*types.KeySource) keyprovider.SealerCaps {
		return keyprovider.SealerCaps{FIDO2: true, Token: "PIV_II"}
	}
	if name, note, err := tokenSealFallback(src, fakeSealer{}); err != nil || name != "" || note != "" {
		t.Fatalf("working token: %q %q %v", name, note, err)
	}
	name, note, err := tokenSealFallback(src, fakeSealer{err: unsupported})
	if err != nil || name != keyprovider.SealerFIDO2 || !strings.Contains(note, "with fido2") || strings.Contains(note, "\n") {
		t.Fatalf("no AES-GCM, fido2 available: %q %q %v", name, note, err)
	}

	sealerCaps = func(*types.KeySource) keyprovider.SealerCaps { return keyprovider.SealerCaps{Software: true} }
	if name, _, err := tokenSealFallback(src, fakeSealer{err: unsupported}); err != nil || name != keyprovider.SealerSoftware {
		t.Fatalf("no AES-GCM, key file: %q %v", name, err)
	}

	sealerCaps = func(*types.KeySource) keyprovider.SealerCaps { return keyprovider.SealerCaps{} }
	if _, _, err := tokenSealFallback(src, fakeSealer{err: unsupported}); err == nil || !strings.Contains(err.Error(), "stays v1") {
		t.Fatalf("no fallback: %v", err)
	}

	other := errors.New("C_Login: CKR_PIN_INCORRECT")
	if _, _, err := tokenSealFallback(src, fakeSealer{err: other}); !errors.Is(err, other) {
		t.Fatalf("a PIN error must not fall back: %v", err)
	}
}
