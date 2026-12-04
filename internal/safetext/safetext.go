// Package safetext makes text that came from a remote peer or an input file
// safe to print on a terminal and to put in a report.
package safetext

import (
	"strings"
	"unicode"
)

// unsafe reports whether r must not reach a terminal or a report: control
// characters, format characters (bidirectional overrides, zero-width
// characters), line and paragraph separators, and the replacement character
// that invalid UTF-8 decodes to.
func unsafe(r rune) bool {
	return r == unicode.ReplacementChar || unicode.IsControl(r) ||
		unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
}

// Clean returns s with every control character, C1 control, format character
// (bidirectional overrides, zero-width characters), line or paragraph separator
// and invalid UTF-8 byte replaced by '?'. When limit is positive and s is longer
// than limit characters it is cut there and "..." is appended; limit <= 0 means
// no limit. Terminal escape sequences start with a control character, so none
// survives.
func Clean(s string, limit int) string {
	return clean(s, limit, false)
}

// CleanLines is Clean for text that may span lines: newlines and tabs stay and
// "\r\n" becomes "\n". A lone carriage return does not stay, because on a
// terminal it lets later text overwrite the line before it. A caller that
// prints the result inline must flatten the newlines itself.
func CleanLines(s string, limit int) string {
	return clean(strings.ReplaceAll(s, "\r\n", "\n"), limit, true)
}

func clean(s string, limit int, multiline bool) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if limit > 0 && n >= limit {
			b.WriteString("...")
			break
		}
		switch {
		case multiline && (r == '\n' || r == '\t'):
			b.WriteRune(r)
		case unsafe(r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}
