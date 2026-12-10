package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestWriteJSONSchema(t *testing.T) {
	rep := check.New("tls", "x:443")
	rep.Posture = check.PosturePQ
	rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Pass})
	var buf bytes.Buffer
	if err := writeJSON(&buf, "v0", []*check.Report{rep}); err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if doc.Tool != "pqprobe" || doc.Version != "v0" || doc.Summary.PQ != 1 || len(doc.Reports) != 1 {
		t.Fatalf("%+v", doc)
	}
	// an empty scan still emits an array, not null
	buf.Reset()
	_ = writeJSON(&buf, "v0", nil)
	if !strings.Contains(buf.String(), `"reports": []`) {
		t.Fatalf("empty reports not an array: %s", buf.String())
	}
}

func TestWriteTextShowsRawAndFixOnlyWhereUseful(t *testing.T) {
	rep := check.New("ssh", "h:22")
	rep.Posture = check.PostureClassical
	rep.Add(check.Result{ID: "A", Title: "a", Status: check.Fail, Raw: "boom", Fix: "do x"})
	rep.Add(check.Result{ID: "B", Title: "b", Status: check.Pass, Raw: "hidden", Fix: "hidden fix"})
	var buf bytes.Buffer
	writeText(&buf, []*check.Report{rep}, false, palette{})
	out := buf.String()
	for _, want := range []string{"raw: boom", "fix: do x", "posture: classical", "summary: 0 pq, 0 partial, 1 classical, 0 unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "hidden") {
		t.Errorf("raw/fix of a passing check leaked into output:\n%s", out)
	}
}
