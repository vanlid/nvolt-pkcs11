//go:build pkcs11 || tpm_static

package cli

import (
	"crypto/ecdh"
	"crypto/rsa"
	"fmt"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
)

// ed25519TokenReason is why an ssh-ed25519 key cannot be imported onto a token.
const ed25519TokenReason = "ssh-ed25519 keys cannot be put on a PKCS#11 token: pqvolt uses token keys of type " +
	"RSA, P-256 or P-384; an Ed25519 key would have to be converted to X25519 for key agreement, and hardware " +
	"tokens cannot hold it as an ECDH key. Use it as this machine's software identity instead " +
	"(pqvolt machine init --privkey <file>), or import an RSA/ECDSA key"

// keyImport is a parsed key ready for C_CreateObject.
type keyImport struct {
	path string
	desc string // "RSA-2048", "P-256"
	bits int
	ssh  string // SSH key type for an OpenSSH file, "" for PEM
	rsa  *rsa.PrivateKey
	ec   *ecdh.PrivateKey
}

// prepareKeyImport reads keyFile (only reads: the file is never written,
// moved or deleted) and parses it: an OpenSSH key (ssh-rsa, ecdsa; asks for
// its passphrase) or an RSA PEM key as before.
func prepareKeyImport(keyFile string) (*keyImport, error) {
	abs, data, err := readKeyFileArg(keyFile)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if !sshkey.IsOpenSSH(data) {
		priv, err := nvcrypto.DecodePrivateKeyPEM(data)
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		if priv.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key is %d bits; minimum 2048 required", priv.N.BitLen())
		}
		if priv.N.BitLen() > 4096 {
			return nil, fmt.Errorf("%s: RSA-%d is larger than tokens hold (2048-4096 bits)", abs, priv.N.BitLen())
		}
		return &keyImport{path: abs, desc: fmt.Sprintf("RSA-%d", priv.N.BitLen()), bits: priv.N.BitLen(), rsa: priv}, nil
	}
	// Refuse what cannot go onto a token before asking for a passphrase.
	if t, err := sshkey.PeekType(data); err == nil && t == sshkey.TypeEd25519 {
		return nil, fmt.Errorf("%s: %s", abs, ed25519TokenReason)
	}
	k, err := keyprovider.LoadKeyFile(abs)
	if err != nil {
		return nil, keyFileError(err)
	}
	imp := &keyImport{path: abs, ssh: k.SSHType, bits: k.Bits}
	switch k.KeyType {
	case keytype.RSA:
		if k.Bits > 4096 {
			return nil, fmt.Errorf("%s: RSA-%d is larger than tokens hold (2048-4096 bits)", abs, k.Bits)
		}
		imp.rsa, imp.desc = k.RSA(), fmt.Sprintf("RSA-%d", k.Bits)
	case keytype.P256, keytype.P384, keytype.P521:
		imp.ec = k.EC()
		imp.desc = map[string]string{keytype.P256: "P-256", keytype.P384: "P-384", keytype.P521: "P-521"}[k.KeyType]
	default:
		return nil, fmt.Errorf("%s: %s keys cannot be put on a PKCS#11 token", abs, k.SSHType)
	}
	return imp, nil
}

// importTo puts the key on the token; tpm selects the wolfPKCS11 TPM recipe
// for an EC key (keyprovider.HardwareTPM).
func (k *keyImport) importTo(sess *pkcs11.Session, label string, id []byte, tpm bool) error {
	if k.ec != nil {
		_, err := sess.ImportECPrivateKey(label, id, k.ec, tpm)
		return err
	}
	_, err := sess.ImportRSAPrivateKey(label, id, k.rsa)
	return err
}

// printNote says, for an SSH key, that the token holds a copy and the file
// was left as it is.
func (k *keyImport) printNote(token string) {
	if k.ssh == "" {
		return
	}
	ui.Info("%s The token %s now holds a COPY of the private key; %s was not changed and stays your SSH key.", sameKeyNote, token, k.path)
}
