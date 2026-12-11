package selfupdate

import "testing"

func TestFollowChannel(t *testing.T) {
	tests := []struct {
		current, flag string
		want          Channel
		wantErr       bool
	}{
		{current: "v1.0.25.2-p11", want: Stable},
		{current: "v1.0.25.3-rc1", want: RC},
		{current: "v1.0.25.3-dev.1.gaaaaaaa", want: Dev},
		{current: "v1.0.25.2-p11", flag: "rc", want: RC}, // "include release candidates"
		{current: "v1.0.25.3-rc1", flag: "stable", want: Stable},
		{current: "v1.0.25.2-p11", flag: "dev", wantErr: true}, // never across families
		{current: "v1.0.25.3-rc1", flag: "dev", wantErr: true},
		{current: "v1.0.25.3-dev.1.gaaaaaaa", flag: "stable", wantErr: true},
		{current: "v1.0.25.3-dev.1.gaaaaaaa", flag: "rc", wantErr: true},
		{current: "v1.0.25.2-p11", flag: "beta", wantErr: true},
	}
	for _, tt := range tests {
		got, err := FollowChannel(mustParse(t, tt.current), tt.flag)
		if tt.wantErr {
			if err == nil {
				t.Errorf("FollowChannel(%s, %q) = %s, want error", tt.current, tt.flag, got)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("FollowChannel(%s, %q) = %s, %v; want %s", tt.current, tt.flag, got, err, tt.want)
		}
	}
}

func TestPick(t *testing.T) {
	all := []string{
		"v1.0.25.1-p11", "v1.0.25.2-rc1", "v1.0.25.2-rc2", "v1.0.25.2-p11",
		"v1.0.25.3-rc1", "v1.0.25.3-rc2",
		"v1.0.25.3-dev.40.gaaaaaaa",
	}
	tests := []struct {
		name    string
		current string
		follow  Channel
		cands   []string // nil = all
		want    string   // "" = no update
	}{
		{name: "stable gets newer stable only", current: "v1.0.25.1-p11", follow: Stable, want: "v1.0.25.2-p11"},
		{name: "stable up to date ignores newer rcs", current: "v1.0.25.2-p11", follow: Stable, want: ""},
		{name: "stable with rcs included", current: "v1.0.25.2-p11", follow: RC, want: "v1.0.25.3-rc2"},
		{name: "rc gets newer rc", current: "v1.0.25.3-rc1", follow: RC, want: "v1.0.25.3-rc2"},
		{name: "rc gets the matching stable", current: "v1.0.25.3-rc2", follow: RC,
			cands: []string{"v1.0.25.3-rc1", "v1.0.25.3-p11"}, want: "v1.0.25.3-p11"},
		{name: "rc following stable waits for the stable", current: "v1.0.25.3-rc1", follow: Stable, want: ""},
		{name: "rc following stable takes the matching stable", current: "v1.0.25.3-rc1", follow: Stable,
			cands: []string{"v1.0.25.3-rc2", "v1.0.25.3-p11"}, want: "v1.0.25.3-p11"},
		{name: "stable newest prefers stable over its own rc", current: "v1.0.25.2-p11", follow: RC,
			cands: []string{"v1.0.25.3-rc2", "v1.0.25.3-p11"}, want: "v1.0.25.3-p11"},
		{name: "no downgrade", current: "v1.0.25.4-p11", follow: RC, want: ""},
		{name: "no downgrade from stable to its rc", current: "v1.0.25.3-p11", follow: RC,
			cands: []string{"v1.0.25.3-rc2"}, want: ""},
		{name: "same version is no update", current: "v1.0.25.2-p11", follow: Stable,
			cands: []string{"v1.0.25.2-p11"}, want: ""},
		{name: "dev gets newer dev", current: "v1.0.25.3-dev.12.gbbbbbbb", follow: Dev, want: "v1.0.25.3-dev.40.gaaaaaaa"},
		{name: "dev never gets rc or stable", current: "v1.0.25.2-dev.1.gbbbbbbb", follow: Dev,
			cands: []string{"v1.0.25.3-rc2", "v1.0.26-p11"}, want: ""},
		{name: "release family never gets dev", current: "v1.0.25.2-rc1", follow: RC,
			cands: []string{"v1.0.25.9-dev.1.gaaaaaaa"}, want: ""},
		{name: "dev same height is no update", current: "v1.0.25.3-dev.40.gbbbbbbb", follow: Dev, want: ""},
		{name: "dev follow on a release binary is refused (no candidates)", current: "v1.0.25.2-p11", follow: Dev, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			names := tt.cands
			if names == nil {
				names = all
			}
			var cands []Version
			for _, n := range names {
				cands = append(cands, mustParse(t, n))
			}
			got, ok := Pick(mustParse(t, tt.current), tt.follow, cands)
			switch {
			case tt.want == "" && ok:
				t.Errorf("Pick = %s, want no update", got)
			case tt.want != "" && !ok:
				t.Errorf("Pick = no update, want %s", tt.want)
			case tt.want != "" && got.String() != tt.want:
				t.Errorf("Pick = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRanked(t *testing.T) {
	cands := []Version{mustParse(t, "v1.0.25.3-rc1"), mustParse(t, "v1.0.25.3-p11"), mustParse(t, "v1.0.25.2-p11"), mustParse(t, "v1.0.25.3-rc2")}
	got := Ranked(mustParse(t, "v1.0.25.2-p11"), RC, cands)
	want := []string{"v1.0.25.3-p11", "v1.0.25.3-rc2", "v1.0.25.3-rc1"}
	if len(got) != len(want) {
		t.Fatalf("Ranked = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("Ranked = %v, want %v", got, want)
		}
	}
}
