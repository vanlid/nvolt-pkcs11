package sshkey

import (
	"crypto/ecdh"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// IsOpenSSH reports whether data is an OpenSSH-format private key file
// ("-----BEGIN OPENSSH PRIVATE KEY-----"), as opposed to a PEM (PKCS#1,
// SEC1, PKCS#8) key or anything else.
func IsOpenSSH(data []byte) bool {
	block, _ := pem.Decode(data)
	return block != nil && block.Type == "OPENSSH PRIVATE KEY"
}

// RSA returns the RSA private key of an ssh-rsa key, else nil.
func (k *Key) RSA() *rsa.PrivateKey {
	p, _ := k.priv.(*rsa.PrivateKey)
	return p
}

// EC returns the ECDH private key of an ECDSA key (P-256/384/521) or of a
// converted ssh-ed25519 key (X25519), else nil.
func (k *Key) EC() *ecdh.PrivateKey {
	p, _ := k.priv.(*ecdh.PrivateKey)
	return p
}

// PKCS8 returns the PKCS#8 DER of the converted private key: the RSA key, the
// ECDH key of an ECDSA key, or the X25519 key of an ssh-ed25519 key. It is
// canonical: it depends only on the key, not on the file's encoding, comment
// or passphrase, so it can key the software pq sealer of a machine whose key
// is an SSH key (seal.NewSoftwareKeySealer). The caller clears the result.
func (k *Key) PKCS8() ([]byte, error) {
	if k == nil || k.priv == nil {
		return nil, errors.New("sshkey: no private key")
	}
	return x509.MarshalPKCS8PrivateKey(k.priv)
}
