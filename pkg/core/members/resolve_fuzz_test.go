package members

import (
	"sync"
	"testing"
)

// FuzzResolveFiles: random record files next to a valid genesis, a vouch
// and a removal never panic, and resolution is deterministic. "@vouch" and
// "@removal" as a name stand for the fixture's records (name and content).
func FuzzResolveFiles(f *testing.F) {
	f.Add("x.json", []byte("{}"), "@removal", []byte(nil))
	f.Add("@vouch", []byte(nil), "@removal", []byte(`{"type":"removal"}`))
	f.Add("removal-b-0000000-0000000000000000.json", []byte(`{"type":"removal","v":1}`), "@vouch", []byte(nil))
	var once sync.Once
	var fx *resFix
	var a, b *testMachine
	var named map[string]string
	f.Fuzz(func(t *testing.T, n1 string, d1 []byte, n2 string, d2 []byte) {
		once.Do(func() {
			a, b = newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
			fx = newResFix(t, a)
			named = map[string]string{
				"@vouch":   fx.add(&Vouch{Member: b.member()}, a),
				"@removal": fx.add(&Removal{Member: b.member()}, a),
			}
		})
		files := map[string][]byte{GenesisFile: fx.files[GenesisFile]}
		for i, p := range [][2]any{{n1, d1}, {n2, d2}} {
			n, d := p[0].(string), p[1].([]byte)
			if real, ok := named[n]; ok {
				n = real
				if d == nil || i == 0 {
					d = fx.files[real]
				}
			}
			if n != GenesisFile {
				files[n] = d
			}
		}
		s1, err1 := ResolveFiles(files, fx.id, nil)
		s2, err2 := ResolveFiles(files, fx.id, nil)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("not deterministic")
		}
		if err1 == nil && (s1.StatusOf(b.m.ID) != s2.StatusOf(b.m.ID) || s1.StatusOf(a.m.ID) != s2.StatusOf(a.m.ID)) {
			t.Fatal("not deterministic")
		}
	})
}
