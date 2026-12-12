// Package canon is the canonical JSON encoding of signed vault files: a strict
// subset of RFC 8785 (JCS). Objects have their members sorted by key bytes and
// keys must be ASCII and unique; numbers are integers in ±(2^53-1) without
// fraction, exponent, leading zeros or "-0"; strings must be valid UTF-8 (no
// lone surrogates) and are escaped exactly as JCS does; there is no whitespace
// and exactly one top-level value. Anything ambiguous is rejected, never
// normalized, so a signer and a verifier can never disagree on the bytes.
//
// Pure Go, no I/O. The encoding is frozen at the 1.0.25.3 release and pinned
// by the TEST-ONLY vectors in testdata/vectors/signed (canon.json).
package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of objects and arrays Canonical accepts.
const MaxDepth = 64

const maxSafeInt = 1<<53 - 1

var (
	errTrailing   = errors.New("canon: trailing data")
	errInvalidUTF = errors.New("canon: invalid UTF-8")
	errNotObject  = errors.New("canon: not a JSON object")
)

// value is a parsed JSON value: object, []value, string, int64, bool or nil.
type value any

type member struct {
	key string
	val value
}

type object []member // sorted by key

// Canonical returns the canonical form of the single JSON value in data.
func Canonical(data []byte) ([]byte, error) {
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	writeCompact(&b, v)
	return b.Bytes(), nil
}

// Without returns the canonical form of the top-level object in data with the
// named members removed (absent members are fine).
func Without(data []byte, members ...string) ([]byte, error) {
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	o, ok := v.(object)
	if !ok {
		return nil, errNotObject
	}
	o = slices.DeleteFunc(slices.Clone(o), func(m member) bool { return slices.Contains(members, m.key) })
	var b bytes.Buffer
	writeCompact(&b, o)
	return b.Bytes(), nil
}

// Indent is the writer's form of data: canonical member order (except that
// top-level members named in last are moved to the end, in the given order),
// two-space indent and a trailing newline. Only for writing files:
// verification never depends on whitespace or member order.
func Indent(data []byte, last ...string) ([]byte, error) {
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	if o, ok := v.(object); ok && len(last) > 0 {
		front := slices.DeleteFunc(slices.Clone(o), func(m member) bool { return slices.Contains(last, m.key) })
		for _, k := range last {
			for _, m := range o {
				if m.key == k {
					front = append(front, m)
				}
			}
		}
		v = front
	}
	var b bytes.Buffer
	writeIndent(&b, v, 0)
	b.WriteByte('\n')
	return b.Bytes(), nil
}

func parse(data []byte) (value, error) {
	if !utf8.Valid(data) {
		return nil, errInvalidUTF
	}
	if err := checkSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, syntaxErr(err)
	}
	v, err := parseValue(dec, tok, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errTrailing
	}
	return v, nil
}

func syntaxErr(err error) error {
	if err == io.EOF {
		return errors.New("canon: unexpected end of JSON input")
	}
	return fmt.Errorf("canon: %s", strings.TrimPrefix(err.Error(), "json: "))
}

func parseValue(dec *json.Decoder, tok json.Token, depth int) (value, error) {
	switch t := tok.(type) {
	case json.Delim:
		if depth >= MaxDepth {
			return nil, fmt.Errorf("canon: nested deeper than %d", MaxDepth)
		}
		if t == '[' {
			return parseArray(dec, depth+1)
		}
		if t == '{' {
			return parseObject(dec, depth+1)
		}
		return nil, fmt.Errorf("canon: unexpected %q", rune(t))
	case json.Number:
		return parseNumber(string(t))
	case string:
		return t, nil
	case bool:
		return t, nil
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("canon: unexpected token %v", tok)
}

func parseArray(dec *json.Decoder, depth int) (value, error) {
	arr := []value{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, syntaxErr(err)
		}
		if tok == json.Delim(']') {
			return arr, nil
		}
		v, err := parseValue(dec, tok, depth)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
	}
}

func parseObject(dec *json.Decoder, depth int) (value, error) {
	obj := object{}
	seen := map[string]bool{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, syntaxErr(err)
		}
		if tok == json.Delim('}') {
			slices.SortFunc(obj, func(a, b member) int { return strings.Compare(a.key, b.key) })
			return obj, nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("canon: object key is not a string")
		}
		for i := 0; i < len(key); i++ {
			if key[i] >= utf8.RuneSelf {
				return nil, errors.New("canon: non-ASCII object key")
			}
		}
		if seen[key] {
			return nil, fmt.Errorf("canon: duplicate key %q", key)
		}
		seen[key] = true
		tok, err = dec.Token()
		if err != nil {
			return nil, syntaxErr(err)
		}
		v, err := parseValue(dec, tok, depth)
		if err != nil {
			return nil, err
		}
		obj = append(obj, member{key, v})
	}
}

// parseNumber accepts only integers in ±(2^53-1) written without fraction,
// exponent, leading zeros, a plus sign or "-0".
func parseNumber(s string) (value, error) {
	bad := fmt.Errorf("canon: unsupported number %q", s)
	digits := strings.TrimPrefix(s, "-")
	if digits == "" || strings.ContainsAny(digits, ".eE+-") || (len(digits) > 1 && digits[0] == '0') || s == "-0" {
		return nil, bad
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > maxSafeInt || n < -maxSafeInt {
		return nil, bad
	}
	return n, nil
}

// checkSurrogates rejects \u escapes that encode a lone UTF-16 surrogate
// (encoding/json would silently turn them into U+FFFD).
func checkSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(data) {
				return nil // the decoder reports it
			}
			if data[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(data, i+2)
			if !ok {
				return nil // the decoder reports it
			}
			i += 5
			switch {
			case r >= 0xd800 && r <= 0xdbff:
				if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
					return errInvalidUTF
				}
				lo, ok := hex4(data, i+3)
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return errInvalidUTF
				}
				i += 6
			case r >= 0xdc00 && r <= 0xdfff:
				return errInvalidUTF
			}
		}
	}
	return nil
}

func hex4(data []byte, at int) (rune, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(data[at:at+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	return rune(n), true
}

func writeCompact(b *bytes.Buffer, v value) {
	switch t := v.(type) {
	case object:
		b.WriteByte('{')
		for i, m := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, m.key)
			b.WriteByte(':')
			writeCompact(b, m.val)
		}
		b.WriteByte('}')
	case []value:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCompact(b, e)
		}
		b.WriteByte(']')
	default:
		writeScalar(b, v)
	}
}

func writeIndent(b *bytes.Buffer, v value, depth int) {
	nl := func(d int) {
		b.WriteByte('\n')
		b.WriteString(strings.Repeat("  ", d))
	}
	switch t := v.(type) {
	case object:
		if len(t) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, m := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			nl(depth + 1)
			writeString(b, m.key)
			b.WriteString(": ")
			writeIndent(b, m.val, depth+1)
		}
		nl(depth)
		b.WriteByte('}')
	case []value:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			nl(depth + 1)
			writeIndent(b, e, depth+1)
		}
		nl(depth)
		b.WriteByte(']')
	default:
		writeScalar(b, v)
	}
}

func writeScalar(b *bytes.Buffer, v value) {
	switch t := v.(type) {
	case string:
		writeString(b, t)
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case nil:
		b.WriteString("null")
	}
}

// writeString escapes s as JCS does: \" \\ \b \f \n \r \t, other code points
// below 0x20 as \u00xx (lowercase hex), everything else literal.
func writeString(b *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}
