package release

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
	releaseKeys = []TrustedKey{
		{Ed25519: "R8r1UdyjKfnBBuCiKxUSftdaZl8uRJwOBlC2Duzhkkc=", MLDSA65: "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"}, // SHA256:yGZIMnVKcRhEqUiZ7czE2f3sO4B25hPYOCdRPQmjxJw=
	}

	// ===== DEV KEY SLOT ==============================================
	// The dev key signs the rolling dev release in CI (release.yml, secret
	// DEV_RELEASE_SIGNING_KEY). Only pqvolt-dev trusts it.
	devKeys = []TrustedKey{
		{Ed25519: "RNIdXP52fFAZPtowtdr5HNmWBp0ZAICKXse3ePPpdAY=", MLDSA65: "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"}, // SHA256:FYbzcMyOD4VlhFGf4bbU90tWLNzQrbB5b2/SAW7RRrM=
	}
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
