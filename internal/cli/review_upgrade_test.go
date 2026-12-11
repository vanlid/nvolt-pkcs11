package cli

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

type flakyKey struct{ hybrid.ClassicalKey }

func (flakyKey) Recover([]byte) ([]byte, error) { return nil, errors.New("token busy") }

// Review 25.4 B-M6: a failure to open the signing seed that does not prove
// the seed lost (token busy, PIN cache, touch timeout) aborts the upgrade;
// only a seed that cannot be opened with this machine's keys counts as lost.
func TestUpgradeSigningTransientFailureNotLost(t *testing.T) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	pqSeed, _ := hybrid.GenerateMLKEMSeed()
	pq, ek, _ := hybrid.NewMLKEMKeyFromSeed(pqSeed)
	mi := &types.MachineInfo{ID: "m-abcdefg", KeyType: "p256", Fingerprint: hybrid.Fingerprint(der),
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		PQ:        &types.PQInfo{Alg: "ml-kem-768", PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek)}}
	seed, _ := sign.GenerateSeed()
	si, err := members.NewSigningInfo(mi, seed)
	if err != nil {
		t.Fatal(err)
	}
	mi.Signing = si
	ck := hybrid.NewSoftwareP256Key(priv)
	byFP := map[string]hybrid.PQKey{mi.PQ.Fingerprint: pq}
	// transient: error, not lost
	_, _, lost, err := upgradeSigning(mi, mi.PQ, byFP, func() (hybrid.ClassicalKey, error) { return flakyKey{ck}, nil })
	if err == nil || lost {
		t.Fatalf("transient failure: lost=%v err=%v", lost, err)
	}
	// the right keys: kept
	if _, k, lost, err := upgradeSigning(mi, mi.PQ, byFP, func() (hybrid.ClassicalKey, error) { return ck, nil }); err != nil || lost || k == nil {
		t.Fatalf("right keys: lost=%v err=%v", lost, err)
	}
	// another classical key (the seed cannot be opened with this
	// machine's keys): lost
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, _, lost, err := upgradeSigning(mi, mi.PQ, byFP, func() (hybrid.ClassicalKey, error) { return hybrid.NewSoftwareP256Key(other), nil }); err != nil || !lost {
		t.Fatalf("wrong key: lost=%v err=%v", lost, err)
	}
	// no pq key for the seed's wrap: lost
	if _, _, lost, err := upgradeSigning(mi, mi.PQ, map[string]hybrid.PQKey{}, func() (hybrid.ClassicalKey, error) { return ck, nil }); err != nil || !lost {
		t.Fatalf("pq gone: lost=%v err=%v", lost, err)
	}
}
