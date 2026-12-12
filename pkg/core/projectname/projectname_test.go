package projectname

import "testing"

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"MyProject":        "myproject",
		"my project":       "my-project",
		"my--project":      "my-project",
		"@org/project":     "org-project",
		"-project-":        "project",
		"My Cool Project!": "my-cool-project",
		"a_b":              "a_b",
		"":                 "",
		"!!!":              "",
		"Über":             "ber",
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}
