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
	// The dev key signs the rolling dev release's release.json. Only
	// pqvolt-dev trusts it. Since 25.3 the signer (deploy/signer) signs it,
	// with the key in the vault (project pqvolt-dev-signing, variable
	// DEV_SIGNING_KEY), like the release key.
	// Rotation (user ruling 2026-12-12: "accept the new dev key with a
	// one-time reinstall of dev installs; no dual-trust window"): the old dev
	// key, whose private part only ever existed as the GitHub secret
	// DEV_RELEASE_SIGNING_KEY, is gone from this list. A pqvolt-dev built
	// before this change trusts only the old key, so it refuses every release
	// from now on and is reinstalled once with install.sh. Nothing in
	// releaseKeys changes.
	devKeys = []TrustedKey{
		{Ed25519: "/KXNQ7sKQfp/U2muTSxELhYXdMiVS6oRZ8z/hLhltpA=", MLDSA65: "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"}, // SHA256:1qpQhsconmc0SQn5dFx/UIkq6fgdBrIA97QUMNNu4KA=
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
