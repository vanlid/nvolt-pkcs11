package machineid

import (
	"regexp"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	tests := []struct {
		name, host, fp, want string
	}{
		{"mac", "ignored", "SHA256:abcd1234xyz", "mac-abcd123"},
		{"", "macmini", "SHA256:abcd1234xyz", "m-macmini-abcd123"},
		{"", "", "SHA256:abcd1234xyz", "m-abcd123"},
		{"", "unknown", "SHA256:abcd1234xyz", "m-abcd123"},
		// '/', '\' and ':' become '_' (base64 contains '/').
		{"pc", "", `SHA256:a/b\c:de9`, "pc-a_b_c_d"},
		{"m-pixel-10", "", "SHA256:HdFPGJ+kq0", "m-pixel-10-HdFPGJ+"},
	}
	for _, tt := range tests {
		if got := Generate(tt.name, tt.host, tt.fp); got != tt.want {
			t.Errorf("Generate(%q,%q,%q) = %q, want %q", tt.name, tt.host, tt.fp, got, tt.want)
		}
	}
	// A fingerprint too short for a 7-char suffix falls back to a numeric
	// timestamp suffix.
	if got := Generate("test", "", "SHA256:short"); !regexp.MustCompile(`^test-[0-9]+$`).MatchString(got) {
		t.Errorf("short fingerprint: got %q, want test-<digits>", got)
	}
}

func TestValidate(t *testing.T) {
	for _, ok := range []string{"", "good-name_1.x", "wvanl-pixel-10", "m-mac-abc+12_"} {
		if err := Validate(ok); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"../evil", "a/b", `a\b`, "..", "a..b", "bad\x01name", "tab\tname", "nul\x00"} {
		err := Validate(bad)
		if err == nil || !strings.Contains(err.Error(), "machine name") {
			t.Errorf("Validate(%q) = %v, want a machine name error", bad, err)
		}
	}
}

func TestSuggestPrefix(t *testing.T) {
	tests := []struct {
		ids  []string
		want string
	}{
		{[]string{"wvanl-pixel-1dc14f18", "wvanl-mac-ab12cd3"}, "wvanl-"},
		// Same device type twice: still only the first segment, so the app
		// never suggests "wvanl-pixel-pixel-10".
		{[]string{"wvanl-pixel-1dc14f18", "wvanl-pixel-ab12cd3"}, "wvanl-"},
		{[]string{"wvanl-abc1234", "wvanl-xyz9876", "wvanl-pc-k_9aB+c"}, "wvanl-"},
		// Fewer than two distinct IDs: no evidence of a convention.
		{nil, ""},
		{[]string{"wvanl-mac-ab12cd3"}, ""},
		{[]string{"wvanl-mac-ab12cd3", "wvanl-mac-ab12cd3"}, ""},
		// First segments differ.
		{[]string{"wvanl-mac-ab12cd3", "alice-pc-xyz1234"}, ""},
		{[]string{"abc-x1", "abd-y2"}, ""},
		// An ID without '-' has no prefix.
		{[]string{"wvanl-mac-ab12cd3", "wvanl"}, ""},
		// CLI defaults share "m-": that is the default, not a user prefix.
		{[]string{"m-mac-ab12cd3", "m-pc-xyz1234"}, ""},
		{[]string{"m-mac-ab12cd3", "wvanl-pc-xyz1234"}, ""},
		// Empty IDs and invalid prefixes are ignored / refused.
		{[]string{"", "wvanl-a-1234567", "wvanl-b-1234567"}, "wvanl-"},
		{[]string{"a..b-x", "a..b-y"}, ""},
		{[]string{"-x", "-y"}, ""},
	}
	for _, tt := range tests {
		if got := SuggestPrefix(tt.ids); got != tt.want {
			t.Errorf("SuggestPrefix(%q) = %q, want %q", tt.ids, got, tt.want)
		}
	}
}

func TestSanitizeDevice(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Pixel 10", "pixel-10"},
		{"pixel-10", "pixel-10"},
		{"  Willy's Pixel 10 Pro!! ", "willy-s-pixel-10-pro"},
		{"iPhone", "iphone"},
		{"SM_G991B", "sm-g991b"},
		{"Żółw Phone", "w-phone"},
		{"---", ""},
		{"", ""},
		{strings.Repeat("a", 40), strings.Repeat("a", 32)},
		{strings.Repeat("a", 31) + " b", strings.Repeat("a", 31)},
	}
	for _, tt := range tests {
		if got := SanitizeDevice(tt.in); got != tt.want {
			t.Errorf("SanitizeDevice(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSuggestName(t *testing.T) {
	tests := []struct {
		ids          []string
		device, want string
	}{
		{[]string{"wvanl-pixel-1dc14f18", "wvanl-mac-ab12cd3"}, "Pixel 10", "wvanl-pixel-10"},
		{[]string{"m-mac-ab12cd3"}, "Pixel 10", "m-pixel-10"},
		{nil, "iPhone", "m-iphone"},
		{nil, "", "m-device"},
		{[]string{"wvanl-a-1234567", "wvanl-b-1234567"}, "!!!", "wvanl-device"},
	}
	for _, tt := range tests {
		got := SuggestName(tt.ids, tt.device)
		if got != tt.want {
			t.Errorf("SuggestName(%q,%q) = %q, want %q", tt.ids, tt.device, got, tt.want)
		}
		if err := Validate(got); err != nil {
			t.Errorf("SuggestName result %q invalid: %v", got, err)
		}
	}
}
