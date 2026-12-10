package selfupdate

import "testing"

func TestParseVersion(t *testing.T) {
	tests := []struct {
		in      string
		channel Channel
		family  Family
		wantErr bool
	}{
		{in: "v1.0.25.2-p11", channel: Stable, family: FamilyRelease},
		{in: "v1.0.26.1", channel: Stable, family: FamilyRelease},
		{in: "v1.0.25", channel: Stable, family: FamilyRelease},
		{in: "v1.0.25.3-rc1", channel: RC, family: FamilyRelease},
		{in: "v1.0.25.3-rc12", channel: RC, family: FamilyRelease},
		{in: "v1.0.25.3-dev.12.g5b1e9b1", channel: Dev, family: FamilyDev},
		{in: "dev", wantErr: true}, // local build
		{in: "", wantErr: true},
		{in: "1.0.25.3", wantErr: true},
		{in: "v1.0.25.3-beta1", wantErr: true},
		{in: "v1.0.25.3-rc", wantErr: true},
		{in: "v1.0.25.3-dev.x.g5b1e9b1", wantErr: true},
		{in: "v1..2", wantErr: true},
		{in: "v1.0.25.3-p11-rc1", wantErr: true},
		// numbers that overflow int are refused, not read as 0
		{in: "v1.0.25.3-rc99999999999999999999", wantErr: true},
		{in: "v1.0.25.3-dev.99999999999999999999.gabcdef0", wantErr: true},
		{in: "v99999999999999999999.0", wantErr: true},
	}
	for _, tt := range tests {
		v, err := ParseVersion(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseVersion(%q) = %+v, want error", tt.in, v)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseVersion(%q): %v", tt.in, err)
			continue
		}
		if v.Channel != tt.channel || v.Family() != tt.family || v.String() != tt.in {
			t.Errorf("ParseVersion(%q) = channel %s family %s string %q", tt.in, v.Channel, v.Family(), v.String())
		}
	}
}

func TestCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"v1.0.25.2-p11", "v1.0.25.2-p11", 0},
		{"v1.0.25.2-p11", "v1.0.25.2", 0}, // -p11 and no suffix are both stable
		{"v1.0.25.3-p11", "v1.0.25.2-p11", 1},
		{"v1.0.25.1", "v1.0.25", 1}, // fork build sorts after its upstream base
		{"v1.0.26", "v1.0.25.9", 1},
		{"v1.0.25.10-p11", "v1.0.25.9-p11", 1}, // numeric, not lexical
		{"v1.0.25.3-rc2", "v1.0.25.3-rc1", 1},
		{"v1.0.25.3-rc10", "v1.0.25.3-rc9", 1},
		{"v1.0.25.3-p11", "v1.0.25.3-rc9", 1}, // the matching stable is newer than its rcs
		{"v1.0.25.3-rc1", "v1.0.25.2-p11", 1},
		{"v1.0.25.3-dev.13.gaaaaaaa", "v1.0.25.3-dev.12.gbbbbbbb", 1},
		{"v1.0.25.4-dev.1.gaaaaaaa", "v1.0.25.3-dev.99.gbbbbbbb", 1},
		{"v1.0.25.3-dev.12.gaaaaaaa", "v1.0.25.3-dev.12.gbbbbbbb", 0}, // same height: not newer
	}
	for _, tt := range tests {
		a, b := mustParse(t, tt.a), mustParse(t, tt.b)
		if got := Compare(a, b); got != tt.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := Compare(b, a); got != -tt.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func mustParse(t *testing.T, s string) Version {
	t.Helper()
	v, err := ParseVersion(s)
	if err != nil {
		t.Fatalf("ParseVersion(%q): %v", s, err)
	}
	return v
}
