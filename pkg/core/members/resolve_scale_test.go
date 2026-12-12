package members

import (
	"fmt"
	"testing"
	"time"
)

// Many vouches and many removals signed by a removed key: resolution stays
// fast (each distinct removal costs one graph walk; states are cached).
func TestResolveScalesWithRemovalFlood(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	pub := PublicOf(b.key.Public())
	for i := 0; i < 200; i++ {
		f.add(&Vouch{Member: Member{MachineID: fmt.Sprintf("m%d-abcdefg", i), Signing: &pub, PublicKeyFP: "x", PQFP: "y"}}, a)
	}
	f.add(&Removal{Member: b.member()}, a)
	for i := 0; i < 60; i++ {
		ts := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
		f.add(&Removal{Member: a.member(), CreatedAt: ts}, b)
		f.add(&Removal{Member: Member{MachineID: fmt.Sprintf("m%d-abcdefg", i), Signing: &pub, PublicKeyFP: "x", PQFP: "y"}, CreatedAt: ts}, b)
	}
	t0 := time.Now()
	st := f.resolve()
	d := time.Since(t0)
	t.Logf("resolve: %v", d)
	wantNotMember(t, st, b)
	if d > 20*time.Second {
		t.Fatalf("resolution too slow: %v", d)
	}
}
