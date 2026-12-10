package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

var sgr = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestParseColor(t *testing.T) {
	for in, want := range map[string]string{"": colorAuto, "auto": colorAuto, " ALWAYS ": colorAlways, "never": colorNever} {
		if got, err := parseColor(in); err != nil || got != want {
			t.Errorf("parseColor(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := parseColor("yes"); err == nil || !strings.Contains(err.Error(), "--color") {
		t.Errorf("an unknown value must be an error: %v", err)
	}
}

func TestColorFor(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	var buf bytes.Buffer
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cases := []struct {
		name   string
		flag   string
		w      io.Writer
		toFile bool
		want   bool
	}{
		{"never", colorNever, &buf, false, false},
		{"always into a buffer", colorAlways, &buf, false, true},
		{"always into -o", colorAlways, f, true, true},
		{"auto into a buffer (a pipe in tests)", colorAuto, &buf, false, false},
		{"auto into a regular file", colorAuto, f, false, false},
		{"auto with -o", colorAuto, f, true, false},
	}
	for _, c := range cases {
		if got := colorFor(c.flag, c.w, c.toFile); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	t.Setenv("NO_COLOR", "1")
	if !colorFor(colorAlways, &buf, false) {
		t.Error("--color always overrides NO_COLOR")
	}
}

func colorReport() []*check.Report {
	r := check.New("tls", "srv.example:443")
	r.Posture, r.Mode = check.PosturePartial, "classical-preferred"
	r.Score = &check.Score{Total: 68, Max: 100, Grade: "C", Parts: []check.ScorePart{{Name: "key exchange", Points: 45, Max: 45, Detail: "hybrid"}}}
	r.Add(check.Result{ID: "TLS-KEX-X25519MLKEM768", Title: "X25519MLKEM768", Status: check.Pass, Detail: "accepted", Evidence: check.EvidenceKeyShare})
	r.Add(check.Result{ID: "TLS-KEX-NEGOTIATED", Title: "negotiated", Status: check.Warn, Detail: "x25519", Fix: "prefer the hybrid\nGroups = X25519MLKEM768:X25519"})
	r.Add(check.Result{ID: "TLS-10-ACCEPTED", Title: "TLS 1.0", Status: check.Fail, Raw: "handshake completed"})
	r.Add(check.Result{ID: "TLS-CERT", Title: "cert", Status: check.Info, Detail: "\x1b[31mforged \x1b]0;title\x07 text"})
	r.Add(check.Result{ID: "TLS-MODE", Title: "mode", Status: check.Unknown, Raw: "i/o timeout"})
	r.Note("control passed")
	other := check.New("ssh", "h:22")
	other.Posture = check.PosturePQ
	return []*check.Report{r, other}
}

// Colour changes no character of the report: with the escape sequences
// removed, the coloured text is the plain text.
func TestColoredTextMatchesPlain(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		var plain, colored bytes.Buffer
		if err := renderColor(&plain, formatText, "t", colorReport(), verbose, palette{}); err != nil {
			t.Fatal(err)
		}
		if err := renderColor(&colored, formatText, "t", colorReport(), verbose, palette{on: true}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(plain.String(), "\x1b") {
			t.Fatalf("plain output carries an escape:\n%q", plain.String())
		}
		if got := sgr.ReplaceAllString(colored.String(), ""); got != plain.String() {
			t.Fatalf("verbose=%v: layout differs\nplain:\n%s\ncolored, stripped:\n%s", verbose, plain.String(), got)
		}
		out := colored.String()
		for _, want := range []string{
			"\x1b[1;32mPASS\x1b[0m", "\x1b[1;31mFAIL\x1b[0m", "\x1b[1;33mWARN\x1b[0m", "\x1b[36mINFO\x1b[0m", "\x1b[35mUNKN\x1b[0m",
			"[posture: \x1b[1;33mpartial\x1b[0m]", "[posture: \x1b[1;32mpq\x1b[0m]", "(\x1b[1;31mC\x1b[0m)",
			"\x1b[34mfix:\x1b[0m", "\x1b[34mnote:\x1b[0m", "\x1b[1;32m1 pq\x1b[0m", "0 classical",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("verbose=%v: missing %q in\n%q", verbose, want, out)
			}
		}
	}
}

// Every escape sequence in a coloured report is one pqprobe wrote: the
// sequences a server put in its text are gone before colour is added.
func TestColoredTextHasOnlyOwnEscapes(t *testing.T) {
	var b bytes.Buffer
	if err := renderColor(&b, formatText, "t", colorReport(), true, palette{on: true}); err != nil {
		t.Fatal(err)
	}
	if n, own := strings.Count(b.String(), "\x1b"), len(sgr.FindAllString(b.String(), -1)); n != own {
		t.Fatalf("%d escapes, %d of them SGR sequences pqprobe writes:\n%q", n, own, b.String())
	}
	if strings.Contains(b.String(), "\x07") {
		t.Fatal("a BEL from the server reached the terminal")
	}
}

func TestColorFlag(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "wg0.conf")
	body := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 10.0.0.2/32\n"
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NO_COLOR", "")
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"--color", "always"}, true},
		{[]string{"--color", "never"}, false},
		{nil, false}, // auto, and the test output is not a terminal
		{[]string{"--color", "always", "--format", "json"}, false},
		{[]string{"--color", "always", "--format", "csv"}, false},
	} {
		out, _, _, err := runApp(t, append([]string{"wireguard", "conf", conf}, c.args...)...)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got := strings.Contains(out, "\x1b["); got != c.want {
			t.Errorf("%v: colour %v, want %v:\n%q", c.args, got, c.want, out)
		}
	}
	if _, _, _, err := runApp(t, "wireguard", "conf", conf, "--color", "rainbow"); err == nil || !strings.Contains(err.Error(), "--color") {
		t.Fatalf("an unknown --color must be rejected: %v", err)
	}
}
