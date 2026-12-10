package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func authReport() *check.Report {
	r := check.New("ssh", "h:22")
	r.Posture, r.Auth = check.PosturePQ, check.AuthClassical
	r.Add(check.Result{ID: "SSH-KEX-PQ", Title: "offered", Status: check.Pass, Evidence: check.EvidenceAdvertised})
	r.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Title: "confirmed", Status: check.Pass, Evidence: check.EvidenceHandshake})
	r.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "x", Title: "share only", Status: check.Pass, Evidence: check.EvidenceKeyShare})
	return r
}

// The posture covers key exchange only; every format must carry the separate
// authentication standing.
func TestAuthInEveryFormat(t *testing.T) {
	reps := []*check.Report{authReport()}
	var txt bytes.Buffer
	if err := render(&txt, formatText, "t", reps, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(txt.String(), "auth=classical") {
		t.Fatalf("text:\n%s", txt.String())
	}
	var js bytes.Buffer
	if err := render(&js, formatJSON, "t", reps, false); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Reports []struct {
			Auth string `json:"auth"`
		} `json:"reports"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil || doc.Reports[0].Auth != "classical" {
		t.Fatalf("json: %v %s", err, js.String())
	}
	var cs bytes.Buffer
	if err := render(&cs, formatCSV, "t", reps, false); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&cs).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := -1
	for i, h := range rows[0] {
		if h == "auth" {
			col = i
		}
	}
	if col < 0 || rows[1][col] != "classical" {
		t.Fatalf("csv header %v row %v", rows[0], rows[1])
	}
	var html bytes.Buffer
	if err := render(&html, formatHTML, "t", reps, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "authentication <b>classical</b>") {
		t.Fatal("html lacks the authentication field")
	}
}

// A pass that rests on less than a completed exchange names its evidence in
// the text report even without -v; a proven pass does not need to.
func TestTextShowsWeakEvidenceOnPasses(t *testing.T) {
	var b bytes.Buffer
	writeText(&b, sanitized([]*check.Report{authReport()}), false, palette{})
	out := b.String()
	for _, want := range []string{"offered [evidence: advertised]", "[evidence: server_key_share]"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "evidence: completed_handshake") {
		t.Errorf("a proven pass was annotated:\n%s", out)
	}
}
