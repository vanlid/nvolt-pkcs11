package selfupdate

import (
	"encoding/base64"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

// TrustedKey is a public release-signing key as compiled into pqvolt: both
// halves of a pkg/core/sign public key in standard base64. `pqvolt
// release-key generate` prints a new key in exactly this form.
type TrustedKey struct {
	Ed25519 string
	MLDSA65 string
}

// The keys self-update trusts for release.json.sig, per family. Each list
// may hold more than one key, so a rotation release can trust the old and
// the new key; drop the old one a release later.
//
// The two lists never mix: pqvolt (and the nvolt alias) trusts releaseKeys
// only, pqvolt-dev trusts devKeys only.
var (
	// ===== RELEASE KEY SLOT ==========================================
	// The release key lives on the signer (deploy/signer, data volume
	// /data/release-key/release.key); its private part never leaves it.
	// Paste the line `pqvolt release-key generate` printed there below.
	// Empty = this build trusts no release, so self-update refuses every
	// stable/rc release.
	releaseKeys = []TrustedKey{}

	// ===== DEV KEY SLOT ==============================================
	// The dev key signs the rolling dev release in CI (release.yml, secret
	// DEV_RELEASE_SIGNING_KEY). Only pqvolt-dev trusts it.
	devKeys = []TrustedKey{}
)

// KeysFor is the decoded trust list of family fam. An empty list or a
// malformed key is an error: self-update refuses rather than trusting less.
func KeysFor(fam Family) ([]sign.PublicKey, error) {
	var list []TrustedKey
	switch fam {
	case FamilyRelease:
		list = releaseKeys
	case FamilyDev:
		list = devKeys
	default:
		return nil, fmt.Errorf("unknown family %q", fam)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("this pqvolt build has no %s signing key compiled in, so it cannot check a release; update by hand with install.sh", fam)
	}
	return DecodeKeys(list)
}

// DecodeKeys decodes trusted keys (both halves must have the right length).
func DecodeKeys(list []TrustedKey) ([]sign.PublicKey, error) {
	out := make([]sign.PublicKey, 0, len(list))
	for i, k := range list {
		ed, err1 := base64.StdEncoding.Strict().DecodeString(k.Ed25519)
		ml, err2 := base64.StdEncoding.Strict().DecodeString(k.MLDSA65)
		p := sign.PublicKey{Ed25519: ed, MLDSA65: ml}
		if err1 != nil || err2 != nil || p.Fingerprint() == "" {
			return nil, fmt.Errorf("compiled-in signing key %d is malformed", i)
		}
		out = append(out, p)
	}
	return out, nil
}

// GoLiteral is pub as a line for the slots above.
func GoLiteral(pub sign.PublicKey) string {
	return fmt.Sprintf("{Ed25519: %q, MLDSA65: %q}, // %s",
		base64.StdEncoding.EncodeToString(pub.Ed25519),
		base64.StdEncoding.EncodeToString(pub.MLDSA65),
		pub.Fingerprint())
}
