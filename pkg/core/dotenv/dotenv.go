// Package dotenv is the one .env parser and writer of the CLI (`pqvolt push
// -f`, `pqvolt pull`) and the apps (pkg/mobile ImportDotEnv/ExportDotEnv), so
// a file imported on a phone gives exactly the secrets `push -f` would.
//
// Rules (upstream nvolt's parser, plus the "export " prefix):
//   - each line is trimmed; empty lines and lines starting with '#' are skipped;
//   - a leading "export" followed by a space or tab is dropped (shell style);
//   - KEY=VALUE splits at the first '='; key and value are trimmed;
//   - every leading and trailing ' and " is removed from the value (no escape
//     processing, no inline comments: "a # b" keeps " # b");
//   - a line without '=' or with an empty key is an error naming the line
//     number only (never the line: it may hold a value);
//   - a key given twice keeps the later value.
package dotenv

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
)

// maxLine is the longest line Parse accepts (bufio.Scanner's default is 64 KiB).
const maxLine = 1 << 20

// Entry is one KEY=VALUE of a .env file.
type Entry struct {
	Key   string
	Value string
}

// Parse reads .env text and returns its entries in first-seen key order; a
// key given twice appears once, with the later value. Errors never contain
// a line's text.
func Parse(r io.Reader) ([]Entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	var out []Entry
	idx := map[string]int{}
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimSpace(rest)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid format at line %d (expected KEY=VALUE)", n)
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		if k == "" {
			return nil, fmt.Errorf("empty key at line %d", n)
		}
		if i, seen := idx[k]; seen {
			out[i].Value = v
			continue
		}
		idx[k] = len(out)
		out = append(out, Entry{Key: k, Value: v})
	}
	if err := sc.Err(); err != nil {
		if err == bufio.ErrTooLong {
			return nil, fmt.Errorf("line %d is longer than %d bytes", n+1, maxLine)
		}
		return nil, fmt.Errorf("error reading file: %w", err)
	}
	return out, nil
}

// ParseMap is Parse into a map.
func ParseMap(r io.Reader) (map[string]string, error) {
	es, err := Parse(r)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(es))
	for _, e := range es {
		m[e.Key] = e.Value
	}
	return m, nil
}

// Format writes secrets as .env text, one KEY=VALUE line per key, sorted by
// key. A value containing a space, tab, newline, quote or backslash is put in
// double quotes with each " written as \" (the CLI's `pull` format; Parse does
// not undo the escape or join lines, as upstream nvolt).
func Format(secrets map[string]string) string {
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := secrets[k]
		if strings.ContainsAny(v, " \t\n\"'\\") {
			v = `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String()
}
