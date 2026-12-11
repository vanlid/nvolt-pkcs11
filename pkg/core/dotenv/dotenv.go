// Package dotenv is the one .env parser and writer of the CLI (`pqvolt push
// -f`, `pqvolt pull`) and the apps (pkg/mobile ImportDotEnv/ExportDotEnv), so
// a file imported on a phone gives exactly the secrets `push -f` would.
//
// Rules (upstream nvolt's parser, plus the "export " prefix and shell single
// quotes):
//   - empty lines and lines starting with '#' are skipped (after trimming);
//   - a leading "export" followed by a space or tab is dropped (shell style);
//   - KEY=VALUE splits at the first '='; key and value are trimmed;
//   - a key must match KeyPattern (letters, digits, '_', '.', '-'; not
//     starting with a digit, '.' or '-'), as the apps' key names;
//   - a value starting with ' is a POSIX shell single-quoted string: '...'
//     segments, with \' between segments for a literal quote, and it may span
//     lines (a newline inside the quotes is part of the value). Nothing but
//     spaces may follow the closing quote; an unterminated or malformed
//     quoted value is an error. This is what Format writes;
//   - any other value: every leading and trailing ' and " is removed (no
//     escape processing, no inline comments: "a # b" keeps " # b");
//   - errors name the line number only (never the line: it may hold a value);
//   - a key given twice keeps the later value.
//
// Format single-quotes every value that is not plain, so the output is safe
// to `source` in a POSIX shell ($, backticks and newlines stay literal) and
// Parse reads back exactly the same keys and values (review rc1 M7).
package dotenv

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// maxLine is the longest line Parse accepts (bufio.Scanner's default is 64 KiB).
const maxLine = 1 << 20

// KeyPattern is the rule for key names in .env text, both ways: the apps'
// key-name rule. Such a name is a plain shell word: no $, quotes, spaces,
// ';' or newlines, so a key can never inject shell code or another line.
var KeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// ValidKey reports whether k matches KeyPattern.
func ValidKey(k string) bool { return KeyPattern.MatchString(k) }

// Entry is one KEY=VALUE of a .env file.
type Entry struct {
	Key   string
	Value string
}

// scanLF splits on '\n' only and keeps a '\r' (bufio.ScanLines drops it), so
// a CR inside a multi-line quoted value survives; other lines are trimmed.
func scanLF(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// Parse reads .env text and returns its entries in first-seen key order; a
// key given twice appears once, with the later value. Errors never contain
// a line's text.
func Parse(r io.Reader) ([]Entry, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	sc.Split(scanLF)
	var out []Entry
	idx := map[string]int{}
	n := 0
	next := func() (string, bool) {
		if !sc.Scan() {
			return "", false
		}
		n++
		return sc.Text(), true
	}
	for {
		raw, ok := next()
		if !ok {
			break
		}
		line := strings.TrimLeft(raw, " \t\r\v\f")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimLeft(rest, " \t")
		}
		start := n
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid format at line %d (expected KEY=VALUE)", n)
		}
		k = strings.TrimSpace(k)
		if k == "" {
			return nil, fmt.Errorf("empty key at line %d", n)
		}
		if !ValidKey(k) {
			return nil, fmt.Errorf("invalid key name at line %d (letters, digits, '_', '.', '-'; not starting with a digit, '.' or '-')", n)
		}
		v = strings.TrimLeft(v, " \t")
		if strings.HasPrefix(v, "'") {
			dv, err := singleQuoted(v, next)
			if err != nil {
				if sc.Err() != nil {
					break // reported below
				}
				return nil, fmt.Errorf("invalid single-quoted value at line %d: %v", start, err)
			}
			v = dv
		} else {
			v = strings.Trim(strings.TrimSpace(v), "\"'")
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

// singleQuoted decodes s, which starts with ', as a POSIX shell word made of
// '...' segments and \' (a literal quote) between them, reading further lines
// with next while a segment is open. Errors never contain the text.
func singleQuoted(s string, next func() (string, bool)) (string, error) {
	var b strings.Builder
	for {
		// s starts with an opening quote.
		s = s[1:]
		for {
			j := strings.IndexByte(s, '\'')
			if j >= 0 {
				b.WriteString(s[:j])
				s = s[j+1:]
				break
			}
			b.WriteString(s)
			b.WriteByte('\n')
			ns, ok := next()
			if !ok {
				return "", fmt.Errorf("no closing quote")
			}
			s = ns
		}
		for strings.HasPrefix(s, `\'`) {
			b.WriteByte('\'')
			s = s[2:]
		}
		switch {
		case strings.HasPrefix(s, "'"):
			continue
		case strings.TrimSpace(s) == "":
			return b.String(), nil
		default:
			return "", fmt.Errorf("text after the closing quote")
		}
	}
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

// Format writes secrets as .env text, one KEY=VALUE entry per key, sorted
// by key. A value with any byte outside plainValue is single-quoted, and
// each ' in it is written as close quote, backslash-quote, open quote (POSIX
// shell quoting: safe to source, nothing expands), so a value with newlines
// spans lines and Parse reads it back as one value. A key that does not
// match KeyPattern is refused (the error names it quoted with %q).
func Format(secrets map[string]string) (string, error) {
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		if !ValidKey(k) {
			return "", fmt.Errorf("secret name %q cannot be written as .env (letters, digits, '_', '.', '-'; not starting with a digit, '.' or '-')", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(quote(secrets[k]))
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// plainValue is the byte set a value may use unquoted: nothing a POSIX shell
// expands or splits in an assignment, and nothing Parse would change.
const plainValue = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:@%+,=-"

// quote returns v as is when it is empty or only plainValue bytes (so plain
// values stay readable by tools that do not strip quotes, such as
// `docker run --env-file`), else single-quoted.
func quote(v string) string {
	if strings.Trim(v, plainValue) == "" {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
