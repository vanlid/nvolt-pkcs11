package keyprovider

import (
	"bytes"
	"crypto/mlkem"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

func boundSeed(t *testing.T) ([]byte, string) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	fp, err := seal.PQFingerprint(dk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return dk.Bytes(), fp
}

// boundSealerCases returns, per hardware sealer, a sealer for machineID and
// one for another machine on the same device/token.
func boundSealerCases(t *testing.T) map[string]func(machineID string) seal.Sealer {
	dev := newFakeHMACSecretDevice()
	tok := newFakeAESToken()
	return map[string]func(string) seal.Sealer{
		"fido2": func(id string) seal.Sealer {
			s, err := newFIDO2Sealer(dev, id, nil)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"tpm": func(id string) seal.Sealer { return mustTokenSealer(t, tok, id, nil) },
	}
}

func TestHardwareSealersBound(t *testing.T) {
	for name, mk := range boundSealerCases(t) {
		t.Run(name, func(t *testing.T) {
			seed, fp := boundSeed(t)
			b := seal.Binding{MachineID: "m-a", PQFingerprint: fp}
			s := mk("m-a")
			blob, err := seal.SealSeedBound(s, seed, b)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(blob, seed) {
				t.Fatal("seed in blob")
			}
			back, err := seal.UnsealSeedBound(mk("m-a"), blob, b)
			if err != nil || !bytes.Equal(back, seed) {
				t.Fatalf("round trip: %v", err)
			}
			// A's blob in B's machine file: binding refused in clear ...
			if _, err := seal.UnsealSeedBound(mk("m-b"), blob, seal.Binding{MachineID: "m-b", PQFingerprint: fp}); err == nil ||
				!strings.Contains(err.Error(), `belongs to machine "m-a"`) {
				t.Fatalf("other machine: %v", err)
			}
			// ... and a header forged to say B fails inside the sealer
			_, _, hdr, payload, _ := seal.DecodeBoundBlob(blob)
			forged := bytes.Replace(append([]byte{}, hdr...), []byte("m-a"), []byte("m-b"), 1)
			if _, err := seal.UnsealSeedBound(mk("m-b"), append(forged, payload...), seal.Binding{MachineID: "m-b", PQFingerprint: fp}); err == nil {
				t.Fatal("forged header accepted")
			}
			// fingerprint relabel fails inside the sealer even for the same machine
			_, fp2 := boundSeed(t)
			relabel := bytes.Replace(append([]byte{}, hdr...), []byte(fp), []byte(fp2), 1)
			if _, err := seal.UnsealSeedBound(mk("m-a"), append(relabel, payload...), seal.Binding{MachineID: "m-a", PQFingerprint: fp2}); err == nil {
				t.Fatal("relabelled fingerprint accepted")
			}
			// modified payload
			mod := append([]byte{}, blob...)
			mod[len(mod)-2] ^= 1
			if _, err := seal.UnsealSeedBound(mk("m-a"), mod, b); err == nil {
				t.Fatal("modified blob accepted")
			}
			// unbound and bound payloads are not interchangeable
			if _, err := mk("m-a").Unseal(payload); err == nil {
				t.Fatal("bound payload opened by Unseal")
			}
			old, err := seal.SealSeed(mk("m-a"), seed)
			if err != nil {
				t.Fatal(err)
			}
			if back, err := seal.UnsealSeedAny(mk("m-a"), old, &b); err != nil || !bytes.Equal(back, seed) {
				t.Fatalf("legacy blob: %v", err)
			}
			_, oldPayload, _ := seal.DecodeBlob(old)
			if _, err := mk("m-a").(seal.BoundSealer).UnsealBound(oldPayload, hdr); err == nil {
				t.Fatal("unbound payload opened by UnsealBound")
			}
		})
	}
}

func TestFIDO2BoundPayloadVersion(t *testing.T) {
	s, _ := newFIDO2Sealer(newFakeHMACSecretDevice(), "m", nil)
	seed, fp := boundSeed(t)
	blob, err := seal.SealSeedBound(s, seed, seal.Binding{MachineID: "m", PQFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, payload, _ := seal.DecodeBoundBlob(blob)
	if payload[0] != 0x02 {
		t.Fatalf("payload version %d, want 2", payload[0])
	}
	if id, err := FIDO2CredentialID(payload); err != nil || len(id) == 0 {
		t.Fatalf("credential id from bound payload: %v", err)
	}
}
