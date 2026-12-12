package release

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func vManifest(t *testing.T, tag, base string, n int) []byte {
	t.Helper()
	ch, _, ok := ParseTag(tag)
	if !ok {
		t.Fatalf("tag %s", tag)
	}
	b, err := ParseBuild(base, fmt.Sprint(n), fmt.Sprintf("%040x", n))
	if err != nil {
		t.Fatal(err)
	}
	m := &Manifest{Release: tag, Channel: ch, Build: b, Assets: []Asset{{Name: "pqvolt-android.apk", Kind: KindApp, Platform: "android", Variant: "signed", SHA256: strings.Repeat("a", 64), Size: 9}}}
	return m.Marshal()
}

func TestVerify(t *testing.T) {
	rj := vManifest(t, "v1.0.25.3-rc1", "1.0.25.3", 20)
	sig, err := SignReleaseJSON(testReleaseKey, rj)
	if err != nil {
		t.Fatal(err)
	}
	m, err := VerifyWithKeys(trust(testReleaseKey), rj, sig, FamilyRelease, "v1.0.25.3-rc1")
	if err != nil || m.Build.N != 20 || m.Channel != RC {
		t.Fatalf("%+v %v", m, err)
	}
	// Another tag: refused although the signature is good.
	if _, err := VerifyWithKeys(trust(testReleaseKey), rj, sig, FamilyRelease, "v1.0.25.3-rc2"); err == nil || !strings.Contains(err.Error(), "is for v1.0.25.3-rc1") {
		t.Fatalf("moved release.json: %v", err)
	}
	// The dev family never takes an rc, even if it trusted the key.
	if _, err := VerifyWithKeys(trust(testReleaseKey), rj, sig, FamilyDev, "v1.0.25.3-rc1"); err == nil {
		t.Fatal("dev family took an rc")
	}
	// Dev release, dev key: only the dev family.
	dj := vManifest(t, "dev", "1.0.25.3", 30)
	dsig, _ := SignReleaseJSON(testDevKey, dj)
	if _, err := VerifyWithKeys(trust(testDevKey), dj, dsig, FamilyDev, "dev"); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithKeys(trust(testDevKey), dj, dsig, FamilyRelease, "dev"); err == nil {
		t.Fatal("release family took the dev release")
	}
	// No signature, broken signature: ErrBadReleaseSig, nothing parsed.
	for _, s := range [][]byte{nil, []byte("{}"), dsig} {
		if _, err := VerifyWithKeys(trust(testReleaseKey), rj, s, FamilyRelease, "v1.0.25.3-rc1"); !errors.Is(err, ErrBadReleaseSig) {
			t.Fatalf("sig %.20q: %v", s, err)
		}
	}
	// A valid signature over a release.json that does not parse is refused.
	junk := []byte(`{"schema": 9}`)
	jsig, _ := SignReleaseJSON(testReleaseKey, junk)
	if _, err := VerifyWithKeys(trust(testReleaseKey), junk, jsig, FamilyRelease, "v1.0.25.3-rc1"); err == nil {
		t.Fatal("signed junk accepted")
	}
	// Verify uses the compiled-in slots (refuses while a slot is empty).
	if len(releaseKeys) == 0 {
		if _, err := Verify(rj, sig, FamilyRelease, "v1.0.25.3-rc1"); err == nil {
			t.Fatal("empty release slot accepted a release")
		}
	}
}

func TestDecide(t *testing.T) {
	mk := func(tag, base string, n int) *Manifest {
		m, err := ParseManifest(vManifest(t, tag, base, n))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	stable10 := mk("v1.0.25.2", "1.0.25.2", 10)
	rc20 := mk("v1.0.25.3-rc1", "1.0.25.3", 20)
	stable20 := mk("v1.0.25.3", "1.0.25.3", 20)
	dev30 := mk("dev", "1.0.25.3", 30)
	all := []*Manifest{stable10, rc20, dev30, nil}
	cur := func(base string, n int) Build {
		b, err := ParseBuild(base, fmt.Sprint(n), fmt.Sprintf("%040x", n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name    string
		cur     Build
		fam     Family
		setting Channel
		ms      []*Manifest
		want    *Manifest
	}{
		{"stable takes the stable", cur("1.0.25.1", 5), FamilyRelease, Stable, all, stable10},
		{"rc takes the rc", cur("1.0.25.1", 5), FamilyRelease, RC, all, rc20},
		{"dev takes dev", cur("1.0.25.1", 5), FamilyDev, Stable, all, dev30},
		{"same build is up to date", cur("1.0.25.3", 20), FamilyRelease, RC, all, nil},
		{"never a downgrade", cur("1.0.25.3", 25), FamilyRelease, RC, all, nil},
		{"promoted stable before its rc", cur("1.0.25.2", 10), FamilyRelease, RC, []*Manifest{rc20, stable20}, stable20},
		{"dev never moves to a release", cur("1.0.25.3", 31), FamilyDev, Stable, all, nil},
	} {
		if got := Decide(tc.cur, tc.fam, tc.setting, tc.ms); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}
