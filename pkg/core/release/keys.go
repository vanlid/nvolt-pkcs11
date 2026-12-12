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
	// The release key lives in the vault (vanlid/secrets, project
	// pqvolt-release-signing, env v2) and is read only by the signer.
	// Rotated 2026-12-12 (user ruling: a line of the old key leaked into a
	// transcript): this list holds ONLY the new key. The release that
	// carries it is signed once with the old key, so rc1 installs accept it.
	// Empty = this build trusts no release, so self-update refuses every
	// stable/rc release.
	releaseKeys = []TrustedKey{
		{Ed25519: "qiSH6zXerHCkRYmWHwjbuocMjqGrx9KYlt6YxMcmhTI=", MLDSA65: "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"}, // SHA256:KEIwbX+KqBDHTWKqP2PZnHnFPMWokwG7JTNPDzSl6SQ=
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
