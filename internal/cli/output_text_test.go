package cli

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// textOf renders reports the way the command prints them.
func textOf(t *testing.T, reps []*check.Report, verbose bool) string {
	t.Helper()
	var buf bytes.Buffer
	if err := render(&buf, formatText, "test", reps, verbose); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTextShowsHowTheTargetWasReachedAndScored(t *testing.T) {
	out := textOf(t, sampleReports(), false)
	for _, want := range []string{
		"== tls  mx.example.org:25  [posture: partial]\n",
		"   ip=192.0.2.25  starttls=smtp  mode=hybrid-preferred  fallback=classical-accepted\n",
		"  score: 78/100 (C)\n",
		"    note: capped by the weakest certificate\n",
		"  note: SNI override: mx.example.org\n",
		"summary: 0 pq, 1 partial, 0 classical, 1 unknown\n",
		"require: 0 pass, 1 fail, 0 unknown\n",
		"raw: raw one raw two\n",
		"raw: dial tcp: i/o timeout\n",
		"[policy:cnsa]",
		"TLS 1.3 [X25519MLKEM768]", // the subject, because the title does not say it
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, re := range []string{
		`\n    Key exchange\s+45/45\s+X25519MLKEM768 negotiated\n`,
		`\n    Protocol\s+15/15\n`, // no trailing space after a part without detail
		`\n    Certificate\s+10/28\s+rsa-2048\n`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("no match for %s in\n%s", re, out)
		}
	}
	// The fix hangs under its first line, and the explain hint closes the last one.
	wantFix := "        fix: line one\n" + strings.Repeat(" ", 13) + "line two  (pqprobe explain TLS-REQUIRE)\n"
	if !strings.Contains(out, wantFix) {
		t.Errorf("fix block %q missing in\n%s", wantFix, out)
	}
	for _, hidden := range []string{"pass-fix-hidden", "pass-raw-hidden", "evidence:"} {
		if strings.Contains(out, hidden) {
			t.Errorf("%q must not show without -v:\n%s", hidden, out)
		}
	}
	loud := textOf(t, sampleReports(), true)
	if !strings.Contains(loud, "raw: pass-raw-hidden") || !strings.Contains(loud, "evidence: completed_handshake") {
		t.Errorf("-v must show raw text and evidence:\n%s", loud)
	}
	if strings.Contains(loud, "pass-fix-hidden") {
		t.Errorf("-v must not show the fix of a passing check:\n%s", loud)
	}
}

func TestTextDoesNotRepeatASubjectTheTitleHas(t *testing.T) {
	r := check.New("tls", "x:1")
	r.Add(check.Result{ID: "A", Subject: "SecP256r1MLKEM768", Title: "SecP256r1MLKEM768 accepted", Status: check.Pass})
	if out := textOf(t, []*check.Report{r}, false); strings.Contains(out, "[SecP256r1MLKEM768]") {
		t.Errorf("the subject is repeated:\n%s", out)
	}
}

func TestTextFlattensMultiLineFieldsOntoOneLine(t *testing.T) {
	r := check.New("tls", "x:1")
	r.Add(check.Result{ID: "A", Title: "t", Status: check.Warn, Detail: "one\n  two\t three"})
	r.Note("n1\nn2")
	r.Score = &check.Score{
		Total: 1, Max: 2, Grade: "F", Notes: []string{"s1\ns2"},
		Parts: []check.ScorePart{{Name: "p", Points: 1, Max: 2, Detail: "d1\nd2"}},
	}
	out := textOf(t, []*check.Report{r}, false)
	for _, want := range []string{" - one two three\n", "  note: n1 n2\n", "    note: s1 s2\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if !regexp.MustCompile(`\n    p\s+1/2\s+d1 d2\n`).MatchString(out) {
		t.Errorf("score part not on one line:\n%s", out)
	}
}

var resultLine = regexp.MustCompile(`^  (PASS|FAIL|WARN|UNKN|INFO)  `)

// A server controls the text of every field. None of them may start a line that
// reads like a result, a header, a summary, a score or a note of the report.
func TestTextCannotBeForgedThroughAnyField(t *testing.T) {
	forged := "x\n  FAIL  TLS-FAKE  pretend\n== tls  fake:1  [posture: pq]\n" +
		"summary: 9 pq, 0 partial, 0 classical, 0 unknown\nrequire: 9 pass, 0 fail, 0 unknown\n" +
		"  score: 100/100 (A+)\n  note: forged\n"
	var in check.Report
	fill(t, reflect.ValueOf(&in).Elem(), forged)
	in.Posture = check.PostureClassical // the writers switch on these two
	in.Results[0].Status = check.Fail

	for _, verbose := range []bool{false, true} {
		out := textOf(t, []*check.Report{&in}, verbose)
		var results, headers, summaries, requires, scores, notes int
		for _, line := range strings.Split(out, "\n") {
			switch {
			case resultLine.MatchString(line):
				results++
			case strings.HasPrefix(line, "== "):
				headers++
			case strings.HasPrefix(line, "summary: "):
				summaries++
			case strings.HasPrefix(line, "require: "):
				requires++
			case strings.HasPrefix(line, "  score: "):
				scores++
			case strings.HasPrefix(line, "  note: "):
				notes++
			}
		}
		if results != 1 || headers != 1 || summaries != 1 || requires != 0 || scores != 1 || notes != 1 {
			t.Errorf("verbose=%v: %d result, %d header, %d summary, %d require, %d score and %d note lines; want 1, 1, 1, 0, 1, 1:\n%s",
				verbose, results, headers, summaries, requires, scores, notes, out)
		}
	}
}

func TestOneLineCutsOnACharacterBoundary(t *testing.T) {
	got := oneLine(strings.Repeat("é", 300))
	if !utf8.ValidString(got) {
		t.Errorf("cut inside a character: %q", got)
	}
	if want := strings.Repeat("é", 240) + "..."; got != want {
		t.Errorf("got %d runes, want 240 and an ellipsis", utf8.RuneCountInString(got))
	}
	if got := oneLine(strings.Repeat("x", 240)); got != strings.Repeat("x", 240) {
		t.Errorf("text at the limit was cut: %q", got)
	}
	if got := oneLine("a \n\t b"); got != "a b" {
		t.Errorf("whitespace: %q", got)
	}
	if got := oneLine(""); got != "" {
		t.Errorf("empty: %q", got)
	}
}

func TestTagOfAlwaysFillsTheColumn(t *testing.T) {
	for in, want := range map[check.Status]string{
		check.Pass: "PASS", check.Fail: "FAIL", check.Warn: "WARN", check.Unknown: "UNKN", check.Info: "INFO",
		"": "????", "skipped": "SKIP", "no": "NO",
	} {
		if got := tagOf(in); got != want {
			t.Errorf("tagOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSummaryCountsRequireVerdicts(t *testing.T) {
	mk := func(s check.Status) *check.Report {
		r := check.New("tls", "x:1")
		r.Add(check.Result{ID: "TLS-REQUIRE", Status: s})
		return r
	}
	plain := check.New("ssh", "y:22")
	s := summarize([]*check.Report{mk(check.Pass), mk(check.Fail), mk(check.Unknown), mk(check.Unknown), plain})
	if s.Require == nil || *s.Require != (RequireSummary{Pass: 1, Fail: 1, Unknown: 2}) {
		t.Errorf("require summary %+v", s.Require)
	}
	if s.Unknown != 5 {
		t.Errorf("postures are counted apart from the verdicts: %+v", s)
	}
	if summarize([]*check.Report{plain}).Require != nil {
		t.Error("a scan without --require has no require summary")
	}

	var buf bytes.Buffer
	if err := writeJSON(&buf, "v", []*check.Report{plain}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"require"`) {
		t.Errorf("the JSON of a scan without --require names it:\n%s", buf.String())
	}
	buf.Reset()
	if err := writeJSON(&buf, "v", []*check.Report{mk(check.Fail)}); err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil || doc.Summary.Require == nil || doc.Summary.Require.Fail != 1 {
		t.Errorf("JSON summary: %v %+v", err, doc.Summary)
	}
}
