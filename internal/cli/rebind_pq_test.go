package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// Plan B fix wave C1: rebind keeps key_source.pq_sealer.

func setRebindFlags(t *testing.T, pkcs11, software bool) {
	t.Helper()
	o1, o2, o3, o4, o5, o6 := rebindPKCS11, rebindSoftware, rebindModule, rebindURI, rebindPinMode, rebindPrivkey
	t.Cleanup(func() {
		rebindPKCS11, rebindSoftware, rebindModule, rebindURI, rebindPinMode, rebindPrivkey = o1, o2, o3, o4, o5, o6
	})
	rebindPKCS11, rebindSoftware = pkcs11, software
	rebindModule, rebindURI, rebindPinMode, rebindPrivkey = "", "", "prompt", ""
}

// --- C1: rebind keeps key_source.pq_sealer ---

func TestRebindSoftwareKeepsPQSealer(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	setRebindFlags(t, false, true)
	if out, err := captureStdout(runRebind); err != nil {
		t.Fatalf("rebind --software: %v\n%s", err, out)
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.KeySource == nil || mi.KeySource.Source != "software" || mi.KeySource.PQSealer != keyprovider.SealerSoftware {
		t.Fatalf("key_source after rebind: %+v", mi.KeySource)
	}
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("v2 pull after rebind: %v\n%s", err, out)
	}
	_ = f
}

// The hardware direction needs a PKCS#11 token; its two decisions are pure.
func TestRebindKeySourceCarriesPQSealer(t *testing.T) {
	got := rebindKeySource(&types.KeySource{Source: "software", PQSealer: "software"},
		types.KeySource{Source: "pkcs11", Module: "/m.so", URI: "pkcs11:id=%01"})
	if got.Source != "pkcs11" || got.Module != "/m.so" || got.PQSealer != "software" {
		t.Fatalf("rebindKeySource: %+v", got)
	}
	if got := rebindKeySource(nil, types.KeySource{Source: "software"}); got.PQSealer != "" {
		t.Fatalf("no pq sealer to carry: %+v", got)
	}
}

func TestRebindAdviceKeepsPEMForSoftwareSealer(t *testing.T) {
	adv := strings.Join(softwareKeyAdvice(&types.KeySource{Source: "pkcs11", PQSealer: "software"}, "/h/private_key.pem"), "\n")
	if !strings.Contains(adv, "do NOT remove") || strings.Contains(adv, "rm /h/private_key.pem") {
		t.Fatalf("advice for a software-sealed pq seed:\n%s", adv)
	}
	// Without the software sealer the PEM is a leftover for `machine forget
	// --retired` (rc2 item 26, offered by afterRebind): no advice here.
	if adv := softwareKeyAdvice(&types.KeySource{Source: "pkcs11"}, "/h/private_key.pem"); adv != nil {
		t.Fatalf("advice without pq: %q", adv)
	}
}

// After a (simulated) rebind to a token the software sealer still finds the
// PEM: it reads the home path whatever key_source.source says.
func TestSoftwareSealerIgnoresKeySourceSource(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	hp, _ := vault.GetHomePaths()
	mi, _ := vault.LoadMachineInfo()
	mi.KeySource = rebindKeySource(mi.KeySource, types.KeySource{Source: "pkcs11", Module: "/m.so"})
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if k, err := keyprovider.LoadPQKey(f.self.ID); err != nil || k == nil {
		t.Fatalf("LoadPQKey with source pkcs11: %v %v", k, err)
	}
}
