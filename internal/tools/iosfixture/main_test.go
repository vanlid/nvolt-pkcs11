package main

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/mobile"
)

// The fixture is what the Swift test expects: the laptop unlocks demo/default
// from fixture.json alone (raw scalar + framed "fake" blob) and reveals the
// expected value through pkg/mobile.
func TestFixtureUnlocksAsLaptop(t *testing.T) {
	out := filepath.Join(t.TempDir(), "fixture")
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx Fixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if !fx.TestOnly || fx.SealerName != "fake" {
		t.Fatalf("fixture header: %+v", fx)
	}
	scalar, _ := base64.StdEncoding.DecodeString(fx.LaptopP256Scalar)
	priv, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := base64.StdEncoding.DecodeString(fx.LaptopSealedBlob)

	c := mobile.NewClient(t.TempDir(), "")
	id, err := c.AddRepo(fx.RepoURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(id, fx.Project, fx.Environment, fx.LaptopMachineID, p256{priv}, fakeSealer{}, blob); err != nil {
		t.Fatal(err)
	}
	got, err := c.Reveal(id, fx.Project, fx.Environment, fx.Key)
	if err != nil {
		t.Fatal(err)
	}
	if got != fx.Expected {
		t.Fatalf("reveal = %q, want %q", got, fx.Expected)
	}
}

func TestRefusesSSDVolume(t *testing.T) {
	if err := run("/Volumes/x/fixture"); err == nil {
		t.Fatal("want refusal for /Volumes paths")
	}
}

type p256 struct{ k *ecdh.PrivateKey }

func (p256) KeyType() string { return "p256" }
func (p p256) PublicDER() ([]byte, error) {
	return nil, nil // not needed by Unlock
}
func (p p256) Recover(ct []byte) ([]byte, error) { return hybrid.NewSoftwareP256Key(p.k).Recover(ct) }
