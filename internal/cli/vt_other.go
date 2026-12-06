//go:build !windows

package cli

// enableVT is a no-op outside Windows: terminals interpret ANSI escapes.
func enableVT() {}
