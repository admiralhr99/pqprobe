package safetext

import (
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		limit int
		want  string
	}{
		{"plain text is untouched", "SSH-2.0-OpenSSH_10.5", 0, "SSH-2.0-OpenSSH_10.5"},
		{"empty", "", 10, ""},
		{"escape sequence", "\x1b[31mred\x1b[0m", 0, "?[31mred?[0m"},
		{"window title sequence", "\x1b]0;pwned\x07", 0, "?]0;pwned?"},
		{"newline and tab", "a\nb\tc\r", 0, "a?b?c?"},
		{"NUL and DEL", "a\x00b\x7fc", 0, "a?b?c"},
		{"C1 control (single-byte CSI)", "a\u009bb", 0, "a?b"},
		{"bidi override", "a\u202eb", 0, "a?b"},
		{"zero width space", "a\u200bb", 0, "a?b"},
		{"line and paragraph separators", "a\u2028b\u2029c", 0, "a?b?c"},
		{"invalid UTF-8", "a\xffb", 0, "a?b"},
		{"multi-byte text survives", "mail.bücher.example", 0, "mail.bücher.example"},
		{"cut at the limit", "abcdef", 3, "abc..."},
		{"exactly the limit is not cut", "abc", 3, "abc"},
		{"limit counts characters, not bytes", "ééé", 2, "éé..."},
		{"replaced characters count toward the limit", "\x1b\x1b\x1bxyz", 3, "???..."},
		{"zero means no limit", strings.Repeat("a", 1000), 0, strings.Repeat("a", 1000)},
		{"negative means no limit", strings.Repeat("a", 300), -1, strings.Repeat("a", 300)},
	}
	for _, c := range cases {
		if got := Clean(c.in, c.limit); got != c.want {
			t.Errorf("%s: Clean(%q, %d) = %q, want %q", c.name, c.in, c.limit, got, c.want)
		}
	}
}

func TestCleanLines(t *testing.T) {
	bidi, zwsp := string(rune(0x202e)), string(rune(0x200b))
	cases := []struct {
		name  string
		in    string
		limit int
		want  string
	}{
		{"newlines and tabs stay", "a\nb\tc", 0, "a\nb\tc"},
		{"CRLF becomes LF", "a\r\nb\r\n", 0, "a\nb\n"},
		{"a lone CR does not stay", "a\rb", 0, "a?b"},
		{"escape sequence", "x\x1b[2Ky", 0, "x?[2Ky"},
		{"bidi override and zero width", "a" + bidi + "b" + zwsp + "c", 0, "a?b?c"},
		{"NUL and DEL", "a\x00b\x7fc", 0, "a?b?c"},
		{"invalid UTF-8", "a\xffb\n", 0, "a?b\n"},
		{"limit counts characters and newlines", "ab\ncd", 3, "ab\n..."},
		{"empty", "", 0, ""},
	}
	for _, c := range cases {
		if got := CleanLines(c.in, c.limit); got != c.want {
			t.Errorf("%s: CleanLines(%q, %d) = %q, want %q", c.name, c.in, c.limit, got, c.want)
		}
	}
}

func TestCleanLinesLeavesOnlyNewlineAndTabAmongControls(t *testing.T) {
	var in strings.Builder
	for r := rune(0); r < 0x200; r++ {
		in.WriteRune(r)
	}
	for _, r := range CleanLines(in.String(), 0) {
		if r == '\n' || r == '\t' {
			continue
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			t.Fatalf("control character %U survived", r)
		}
	}
}

func TestCleanLeavesNoControlBytes(t *testing.T) {
	var in strings.Builder
	for r := rune(0); r < 0x200; r++ {
		in.WriteRune(r)
	}
	out := Clean(in.String(), 0)
	for _, r := range out {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			t.Fatalf("control character %U survived", r)
		}
	}
}
