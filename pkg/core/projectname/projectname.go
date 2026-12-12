// Package projectname holds the CLI's project-name rule (`pqvolt push -p`,
// project detection), shared with the apps' "New project".
package projectname

import "strings"

// Sanitize cleans a project name as the CLI does: trimmed, every character
// other than ASCII letters, digits, '-' and '_' becomes '-', runs of '-'
// collapse, leading and trailing '-' are dropped, then lowercased. The result
// may be "".
func Sanitize(name string) string {
	name = strings.TrimSpace(name)
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, name)
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	name = strings.Trim(name, "-")
	return strings.ToLower(name)
}
