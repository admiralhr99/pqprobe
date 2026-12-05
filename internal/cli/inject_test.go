package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Server-controlled text lands in element text, in attributes (aria-label,
// title text) and in <pre> blocks. Whatever it contains, the page must not
// gain an element, an event-handler attribute or a URL scheme.
func TestHTMLReportResistsInjectionInEveryContext(t *testing.T) {
	payloads := []string{
		`"><img src=x onerror=alert(1)>`,
		`' onmouseover='alert(1)`,
		`</pre><script>alert(1)</script>`,
		`javascript:alert(1)`,
		`</style><svg onload=alert(1)>`,
		"<!--", "]]>", `{{.}}`,
	}
	for _, p := range payloads {
		r := check.New("tls", p+":443")
		r.Posture, r.Auth, r.Mode, r.Fallback, r.IP, r.StartTLS = check.PostureUnknown, p, p, p, p, p
		r.Add(check.Result{ID: p, Subject: p, Title: p, Status: check.Fail, Detail: p, Fix: p, Raw: p, Evidence: p, Policy: p})
		r.Note(p)
		r.Score = &check.Score{Total: 1, Max: 100, Grade: p, Parts: []check.ScorePart{{Name: p, Points: 1, Max: 45, Detail: p}}, Notes: []string{p}}
		var b bytes.Buffer
		if err := render(&b, formatHTML, p, []*check.Report{r}, true); err != nil {
			t.Fatal(err)
		}
		z := html.NewTokenizer(strings.NewReader(b.String()))
		for {
			tt := z.Next()
			if tt == html.ErrorToken {
				break
			}
			if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
				continue
			}
			tok := z.Token()
			switch tok.Data {
			case "script", "img", "svg", "iframe", "object", "embed", "link", "base", "form":
				t.Fatalf("payload %q produced a <%s> element", p, tok.Data)
			}
			for _, a := range tok.Attr {
				if strings.HasPrefix(strings.ToLower(a.Key), "on") {
					t.Fatalf("payload %q produced an event handler %s=%q on <%s>", p, a.Key, a.Val, tok.Data)
				}
				if a.Key == "href" && !strings.HasPrefix(a.Val, "#") {
					t.Fatalf("payload %q produced a link to %q", p, a.Val)
				}
			}
		}
	}
}

// -o renames a finished temporary file over the destination. A symlink at the
// destination is replaced, never written through, so a link planted in a
// shared directory cannot redirect the report onto another file.
func TestWriteOutputReplacesASymlinkInsteadOfFollowingIt(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "report.json")
	if err := os.Symlink(victim, out); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := writeOutput(out, nil, func(w io.Writer) error { _, err := w.Write([]byte("report")); return err }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatalf("the link target was overwritten: %q", b)
	}
	st, err := os.Lstat(out)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || (st.Mode().Perm() != 0o600 && runtime.GOOS != "windows") { // Windows has no Unix modes
		t.Fatalf("destination %v %v", st.Mode(), err)
	}
	if b, _ := os.ReadFile(out); string(b) != "report" {
		t.Fatalf("report %q", b)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".pqprobe-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
