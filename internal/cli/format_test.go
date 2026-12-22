package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// hostile is text a remote server could put in a report: a terminal escape
// sequence, a bidirectional override, a zero-width space, NUL, a bare CR, CRLF,
// a newline, a tab and markup. The invisible characters are built from code
// points so that nothing invisible sits in this file.
func hostile() string {
	return "a\x1b[31mred\x1b[0m" + string(rune(0x202e)) + "evil" + string(rune(0x200b)) + "\x00" +
		"b\rc\r\nd\ne\tf<script>alert(1)</script>"
}

// sampleReports returns two reports that between them set every field a writer
// reads: a scored one that failed its --require, and one that is unknown.
func sampleReports() []*check.Report {
	a := check.New("tls", "mx.example.org:25")
	a.IP, a.StartTLS = "192.0.2.25", "smtp"
	a.Posture, a.Mode, a.Fallback = check.PosturePartial, check.ModeHybridPreferred, check.FallbackAccepted
	a.Score = &check.Score{
		Total: 78, Max: 100, Grade: "C",
		Notes: []string{"capped by the weakest certificate"},
		Parts: []check.ScorePart{
			{Name: "Key exchange", Points: 45, Max: 45, Detail: "X25519MLKEM768 negotiated"},
			{Name: "Protocol", Points: 15, Max: 15},
			{Name: "Certificate", Points: 10, Max: 28, Detail: "rsa-2048"},
			{Name: "Lifetime", Points: 8, Max: 12, Detail: "90 days"},
		},
	}
	a.Add(check.Result{ID: "TLS-STARTTLS", Title: "STARTTLS upgrade", Status: check.Pass, Evidence: check.EvidenceHandshake, Raw: "250 STARTTLS"})
	a.Add(check.Result{
		ID: "TLS-REQUIRE", Title: "Required mode: pq-only", Status: check.Fail,
		Detail: "mode hybrid-preferred does not satisfy --require pq-only",
		Fix:    "line one\nline two", Evidence: check.EvidenceDerived, Policy: "cnsa", Raw: "raw one\nraw two",
	})
	a.Add(check.Result{ID: "TLS-13", Subject: "X25519MLKEM768", Title: "TLS 1.3", Status: check.Pass, Fix: "pass-fix-hidden", Raw: "pass-raw-hidden"})
	a.Note("SNI override: mx.example.org")

	b := check.New("ssh", "198.51.100.7:22")
	b.Add(check.Result{ID: "SSH-KEX-PQ", Title: "x", Status: check.Unknown, Detail: "no answer", Raw: "dial tcp: i/o timeout"})
	return []*check.Report{a, b}
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]string{
		"": "text", "text": "text", "JSON": "json", " csv ": "csv", "jsonl": "jsonl", "HTML": "html", "CBOM": "cbom", "SARIF": "sarif",
	} {
		got, err := parseFormat(in)
		if err != nil || got != want {
			t.Errorf("parseFormat(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"xml", "yaml", "json,csv", "md", "sarif2"} {
		if _, err := parseFormat(bad); err == nil || !strings.Contains(err.Error(), "--format") {
			t.Errorf("parseFormat(%q): %v", bad, err)
		}
	}
}

func TestFormatResolvesTheJSONAlias(t *testing.T) {
	for _, c := range []struct {
		json    bool
		flag    string
		want    string
		wantErr string
	}{
		{false, "", "text", ""},
		{true, "", "json", ""},
		{true, "json", "json", ""},
		{true, "JSON", "json", ""},
		{true, "csv", "", "conflicts"},
		{false, "csv", "csv", ""},
		{false, "bogus", "", "--format"},
	} {
		got, err := opts{json: c.json, formatFlag: c.flag}.format()
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("json=%v format=%q: error %v, want %q", c.json, c.flag, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("json=%v format=%q: %q, %v; want %q", c.json, c.flag, got, err, c.want)
		}
	}
}

// fill sets every string of v (through pointers, slices and structs) to s,
// allocating what is nil, so that a report has text in every field it has.
func fill(t *testing.T, v reflect.Value, s string) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Ptr:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem(), s)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0), s)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fill(t, v.Field(i), s)
			}
		}
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		// no text
	default:
		t.Fatalf("a %s field (%s) can hold text this test cannot reach: teach fill and sanitized about it", v.Kind(), v.Type())
	}
}

// walkStrings calls fn for every string of v with the path of its field.
func walkStrings(v reflect.Value, path string, fn func(path, s string)) {
	switch v.Kind() {
	case reflect.String:
		fn(path, v.String())
	case reflect.Ptr:
		if !v.IsNil() {
			walkStrings(v.Elem(), path, fn)
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			walkStrings(v.Index(i), path+"[]", fn)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() {
				walkStrings(v.Field(i), path+"."+f.Name, fn)
			}
		}
	}
}

// Every string field of a report goes through sanitized, whatever fields the
// model grows: the test fills them all by reflection.
func TestSanitizedLeavesNoUnsafeTextInAnyField(t *testing.T) {
	var in check.Report
	fill(t, reflect.ValueOf(&in).Elem(), hostile())
	out := sanitized([]*check.Report{&in})
	if len(out) != 1 {
		t.Fatalf("%d reports out of one", len(out))
	}
	multiline := map[string]bool{
		"Report.Notes[]":              true,
		"Report.Results[].Detail":     true,
		"Report.Results[].Fix":        true,
		"Report.Results[].Raw":        true,
		"Report.Score.Notes[]":        true,
		"Report.Score.Parts[].Detail": true,
	}
	seen := 0
	walkStrings(reflect.ValueOf(out[0]).Elem(), "Report", func(path, s string) {
		seen++
		if s == "" {
			t.Errorf("%s was emptied", path)
		}
		if safetext.CleanLines(s, 0) != s {
			t.Errorf("%s still holds text that is unsafe to print or store: %q", path, s)
		}
		if !multiline[path] && strings.ContainsAny(s, "\n\t") {
			t.Errorf("%s is a single line but spans lines: %q", path, s)
		}
		if strings.Contains(s, "\x1b") || strings.ContainsRune(s, 0x202e) {
			t.Errorf("%s keeps a control or bidi character: %q", path, s)
		}
	})
	if seen < 21 {
		t.Errorf("only %d strings were checked: the walk lost fields", seen)
	}
}

func TestSanitizedDoesNotTouchItsInput(t *testing.T) {
	reps := sampleReports()
	reps[0].Results[0].Raw = hostile()
	reps[0].Score.Parts[0].Name = hostile()
	reps[0].Notes[0] = hostile()
	before, err := json.Marshal(reps)
	if err != nil {
		t.Fatal(err)
	}
	out := sanitized(reps)
	if after, _ := json.Marshal(reps); !bytes.Equal(before, after) {
		t.Fatal("sanitized changed the reports it was given")
	}
	out[0].Results[0].Title = "changed"
	out[0].Score.Parts[0].Points = 0
	out[0].Score.Notes[0] = "changed"
	out[0].Notes[0] = "changed"
	if after, _ := json.Marshal(reps); !bytes.Equal(before, after) {
		t.Fatal("the sanitized copy shares memory with the original")
	}
	if got := sanitized([]*check.Report{nil, reps[1]}); len(got) != 1 {
		t.Errorf("a nil report must be dropped, got %d reports", len(got))
	}
}

func TestSanitizedKeepsOrdinaryText(t *testing.T) {
	r := check.New("tls", "bücher.example:443")
	r.Add(check.Result{
		ID: "X", Title: "Zertifikat für 日本", Status: check.Info,
		Fix: "line one\n\tindented\nline three", Detail: "a\r\nb",
	})
	got := sanitized([]*check.Report{r})[0]
	if got.Target != "bücher.example:443" || got.Results[0].Title != "Zertifikat für 日本" {
		t.Errorf("ordinary text was changed: %q %q", got.Target, got.Results[0].Title)
	}
	if got.Results[0].Fix != "line one\n\tindented\nline three" {
		t.Errorf("newlines and tabs of a fix were changed: %q", got.Results[0].Fix)
	}
	if got.Results[0].Detail != "a\nb" {
		t.Errorf("CRLF must become LF: %q", got.Results[0].Detail)
	}
}

func TestRenderRejectsAnUnknownFormatAndHandlesAnEmptyScan(t *testing.T) {
	var buf bytes.Buffer
	if err := render(&buf, "xml", "v", nil, false); err == nil {
		t.Error("unknown format accepted")
	}
	for format, want := range map[string]string{
		formatText:  "summary: 0 pq, 0 partial, 0 classical, 0 unknown",
		formatJSON:  `"reports": []`,
		formatJSONL: "",
		formatCSV:   "target,ip,service",
		formatHTML:  "0 targets",
		formatCBOM:  `"bomFormat": "CycloneDX"`,
		"":          "summary: 0 pq",
	} {
		buf.Reset()
		if err := render(&buf, format, "v", nil, false); err != nil {
			t.Errorf("%q: %v", format, err)
			continue
		}
		if !strings.Contains(buf.String(), want) || (want == "" && buf.Len() != 0) {
			t.Errorf("%q of an empty scan: %q, want it to hold %q", format, buf.String(), want)
		}
	}
}

func TestCSVOneRowPerResultAndNoFormulas(t *testing.T) {
	reps := sampleReports()
	reps[0].Results[1].Title = `=HYPERLINK("x")`
	reps[0].Results[1].Detail = "+1+1"
	reps[0].Results[1].Subject = "-2"
	reps[0].Results[1].Raw = "@SUM(A1)"
	var buf bytes.Buffer
	if err := render(&buf, formatCSV, "v", reps, false); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(&buf)
	r.FieldsPerRecord = len(csvHeader)
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1+3+1 {
		t.Fatalf("%d rows, want a header, three results and one result", len(rows))
	}
	if strings.Join(rows[0], ",") != strings.Join(csvHeader, ",") {
		t.Errorf("header %v", rows[0])
	}
	col := map[string]int{}
	for i, h := range csvHeader {
		col[h] = i
	}
	req := rows[2]
	for _, name := range []string{"title", "detail", "subject", "raw"} {
		if !strings.HasPrefix(req[col[name]], "'") {
			t.Errorf("%s cell %q would run as a formula", name, req[col[name]])
		}
	}
	if req[col["id"]] != "TLS-REQUIRE" || req[col["status"]] != "fail" || req[col["fix"]] != "line one\nline two" {
		t.Errorf("a multi-line fix must survive as one cell: %q", req)
	}
	for _, row := range rows[1:4] {
		for name, want := range map[string]string{
			"target": "mx.example.org:25", "ip": "192.0.2.25", "service": "tls", "starttls": "smtp",
			"posture": "partial", "mode": "hybrid-preferred", "fallback": "classical-accepted", "score": "78", "grade": "C",
		} {
			if row[col[name]] != want {
				t.Errorf("%s = %q, want %q on every row of the report", name, row[col[name]], want)
			}
		}
	}
	last := rows[4]
	if last[col["target"]] != "198.51.100.7:22" || last[col["score"]] != "" || last[col["grade"]] != "" || last[col["status"]] != "unknown" {
		t.Errorf("an unscored report: %q", last)
	}

	// A report with no result still has a row, so a target never vanishes from the file.
	buf.Reset()
	if err := render(&buf, formatCSV, "v", []*check.Report{check.New("tls", "x:1")}, false); err != nil {
		t.Fatal(err)
	}
	rows, err = csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][col["target"]] != "x:1" || rows[1][col["id"]] != "" {
		t.Errorf("a report without results: %v %v", rows, err)
	}
}

func TestCSVCellNeutralizesFormulaStarters(t *testing.T) {
	for in, want := range map[string]string{
		"":          "",
		"plain":     "plain",
		"a=b":       "a=b",
		"=1+1":      "'=1+1",
		"+1":        "'+1",
		"-1":        "'-1",
		"@x":        "'@x",
		"\tx":       "'\tx",
		"\rx":       "'\rx",
		" =1":       "' =1", // importers that trim leading spaces would see a formula
		"  @SUM(1)": "'  @SUM(1)",
		"\u00a0=1":  "'\u00a0=1",
		"\nx":       "'\nx",
		"\uFF1D1+1": "'\uFF1D1+1",
		"\uFF0B1":   "'\uFF0B1",
		"\uFF0D1":   "'\uFF0D1",
		"\uFF20x":   "'\uFF20x",
		"   ":       "   ",
		"TLS-13":    "TLS-13",
		"[v6]:443":  "[v6]:443",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJSONLIsOneCompleteObjectPerLine(t *testing.T) {
	reps := sampleReports()
	reps[0].Results[1].Raw = hostile() // render sanitizes it; a newline must reach the file escaped
	var buf bytes.Buffer
	if err := render(&buf, formatJSONL, "v9", reps, false); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "\n") {
		t.Error("the last line has no newline")
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != len(reps) {
		t.Fatalf("%d lines for %d reports", len(lines), len(reps))
	}
	for i, l := range lines {
		var got struct {
			Tool      string
			Version   string
			Generated string
			check.Report
		}
		if err := json.Unmarshal([]byte(l), &got); err != nil {
			t.Fatalf("line %d is not JSON: %v\n%s", i, err, l)
		}
		if got.Tool != "pqprobe" || got.Version != "v9" || got.Generated == "" {
			t.Errorf("line %d lacks the tool, version or time: %s", i, l)
		}
		if got.Target != reps[i].Target || got.Service != reps[i].Service || got.Posture != reps[i].Posture || len(got.Results) != len(reps[i].Results) {
			t.Errorf("line %d does not carry its report: %s", i, l)
		}
	}
	if strings.Contains(lines[0], "\x1b") || strings.ContainsRune(lines[0], 0x202e) {
		t.Errorf("an unsafe character reached the file: %q", lines[0])
	}
}

// page is what the tests read back from an HTML report.
type page struct {
	text     string          // the text a reader sees
	articles int             // one per report
	ids      map[string]bool // id attributes
	links    map[string]bool // href targets, without the #
	meters   int             // elements with role=meter
	classes  map[string]int  // how many elements carry each class
	labels   []string        // aria-label values
	csp      string          // the Content-Security-Policy of the page
}

// parsePage parses an HTML report and fails the test on anything that would
// load, run or leave the page.
func parsePage(t *testing.T, s string) page {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	p := page{ids: map[string]bool{}, links: map[string]bool{}, classes: map[string]int{}}
	var text strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			text.WriteString(n.Data)
		case html.ElementNode:
			switch n.Data {
			case "script", "link", "img", "iframe", "frame", "object", "embed", "form", "input", "button",
				"base", "svg", "video", "audio", "source", "noscript":
				t.Errorf("the page contains a <%s>", n.Data)
			case "article":
				p.articles++
			case "style":
				return // CSS is not text a reader sees
			}
			var httpEquiv, content string
			for _, a := range n.Attr {
				switch {
				case strings.HasPrefix(a.Key, "on"):
					t.Errorf("event handler %s on <%s>", a.Key, n.Data)
				case a.Key == "src" || a.Key == "srcset" || a.Key == "action" || a.Key == "formaction" || a.Key == "data" || a.Key == "poster":
					t.Errorf("<%s %s=%q> would load something", n.Data, a.Key, a.Val)
				case a.Key == "href":
					if !strings.HasPrefix(a.Val, "#") {
						t.Errorf("a link out of the page: %q", a.Val)
					}
					p.links[strings.TrimPrefix(a.Val, "#")] = true
				case a.Key == "id":
					p.ids[a.Val] = true
				case a.Key == "class":
					for _, c := range strings.Fields(a.Val) {
						p.classes[c]++
					}
				case a.Key == "role" && a.Val == "meter":
					p.meters++
				case a.Key == "aria-label":
					p.labels = append(p.labels, a.Val)
				case a.Key == "http-equiv":
					httpEquiv = a.Val
				case a.Key == "content":
					content = a.Val
				}
			}
			if n.Data == "meta" && strings.EqualFold(httpEquiv, "Content-Security-Policy") {
				p.csp = content
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	p.text = text.String()
	return p
}

func TestHTMLReportIsSelfContainedAndEscaped(t *testing.T) {
	reps := sampleReports()
	reps[0].Target = "<b>mx</b>.example.org:25"
	reps[1].Results[0].Detail = hostile()
	reps[1].Results[0].Raw = hostile()
	reps[1].Notes = []string{hostile()}

	var quiet, loud bytes.Buffer
	if err := render(&quiet, formatHTML, "v1.2.3", reps, false); err != nil {
		t.Fatal(err)
	}
	if err := render(&loud, formatHTML, "v1.2.3", reps, true); err != nil {
		t.Fatal(err)
	}
	src := loud.String()
	if !strings.HasPrefix(src, "<!DOCTYPE html>") {
		t.Errorf("the page starts with %.40q", src)
	}
	for _, bad := range []string{"ZgotmplZ", "http://", "https://", "javascript:", "@import", "url(", "<script"} {
		if strings.Contains(src, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
	for _, r := range src {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || r == 0x202e || r == 0x200b {
			t.Fatalf("an unsafe character %U reached the page", r)
		}
	}
	for _, want := range []string{"flex-grow:1", "width:100%"} {
		if !strings.Contains(src, want) {
			t.Errorf("the page lacks %q: a style value was rejected or lost", want)
		}
	}

	p := parsePage(t, src)
	for _, want := range []string{"default-src 'none'", "style-src 'unsafe-inline'"} {
		if !strings.Contains(p.csp, want) {
			t.Errorf("the Content-Security-Policy %q lacks %q", p.csp, want)
		}
	}
	if strings.Contains(p.csp, "script") || strings.Contains(p.csp, "connect") || strings.Contains(p.csp, "img") {
		t.Errorf("the policy allows more than it needs: %q", p.csp)
	}
	if p.articles != 2 {
		t.Errorf("%d report sections for two reports", p.articles)
	}
	for _, id := range []string{"r1", "r2"} {
		if !p.ids[id] || !p.links[id] {
			t.Errorf("report %s needs an anchor and an index link", id)
		}
	}
	for l := range p.links {
		if !p.ids[l] {
			t.Errorf("the link #%s points nowhere", l)
		}
	}
	for _, want := range []string{
		"2 targets", "pqprobe v1.2.3",
		"<b>mx</b>.example.org:25", // markup shows up as text, not as markup
		"<script>alert(1)</script>",
		"78/100 C", "Grade C", "45/45", "10/28", "rsa-2048",
		"--require: 0 pass, 1 fail, 0 unknown",
		"192.0.2.25", "smtp", "hybrid-preferred", "classical-accepted",
		"Post-quantum", "Partial", "Classical", "Unknown", "Fail", "Pass",
		"✗", "✓", "?",
		"line one\nline two", "raw one\nraw two",
		"evidence: derived", "policy: cnsa",
		"capped by the weakest certificate", "SNI override: mx.example.org",
		"X25519MLKEM768", "TLS 1.3",
	} {
		if !strings.Contains(p.text, want) {
			t.Errorf("the page lacks the text %q", want)
		}
	}
	if strings.Contains(p.text, "pass-fix-hidden") {
		t.Error("the fix of a passing check is shown")
	}
	if !strings.Contains(p.text, "pass-raw-hidden") {
		t.Error("-v must show the raw text of a passing check")
	}
	if strings.Contains(parsePage(t, quiet.String()).text, "pass-raw-hidden") {
		t.Error("the raw text of a passing check is shown without -v")
	}
	if p.meters != 1+4 {
		t.Errorf("%d meters, want the score and its four parts", p.meters)
	}
	for _, c := range []string{"lv-ok", "lv-warn", "lv-bad"} {
		if p.classes[c] == 0 {
			t.Errorf("no meter at level %s: 78 and 100%% are ok, 66%% is warn, 35%% is bad", c)
		}
	}
	if p.classes["tile"] != 4 {
		t.Errorf("%d tiles, want one per posture", p.classes["tile"])
	}
	if p.classes["split"] != 1 {
		t.Errorf("%d split bars for two reports, want one", p.classes["split"])
	}
	found := false
	for _, l := range p.labels {
		found = found || l == "Targets by posture: partial 1, unknown 1"
	}
	if !found {
		t.Errorf("the bar has no accessible name with every part: %q", p.labels)
	}

	// One report has nothing to split.
	var one bytes.Buffer
	if err := render(&one, formatHTML, "v", reps[:1], false); err != nil {
		t.Fatal(err)
	}
	if q := parsePage(t, one.String()); q.classes["split"] != 0 || q.articles != 1 {
		t.Errorf("a single report: %d split bars, %d sections", q.classes["split"], q.articles)
	}
}

func TestWriteOutputIsAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}

	boom := errors.New("boom")
	err := writeOutput(path, nil, func(w io.Writer) error {
		_, _ = io.WriteString(w, "half a report")
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Errorf("a failed write destroyed the old report: %q", b)
	}
	if count() != 1 {
		t.Errorf("a failed write left %d files behind", count()-1)
	}

	if err := writeOutput(path, nil, func(w io.Writer) error { _, err := io.WriteString(w, "new"); return err }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("the report is %q", b)
	}
	if count() != 1 {
		t.Errorf("%d files in the directory, want only the report", count())
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600 (a report maps a network): %v", st.Mode().Perm(), err)
		}
	}

	var buf bytes.Buffer
	if err := writeOutput("", &buf, func(w io.Writer) error { _, err := io.WriteString(w, "to stdout"); return err }); err != nil || buf.String() != "to stdout" {
		t.Errorf("no path must write to the writer: %q %v", buf.String(), err)
	}
	if err := writeOutput(filepath.Join(dir, "missing", "r.json"), nil, func(io.Writer) error { return nil }); err == nil {
		t.Error("a path in a missing directory was accepted")
	}
}

func TestCheckOutputPath(t *testing.T) {
	dir := t.TempDir()
	if err := checkOutputPath(""); err != nil {
		t.Errorf("no path: %v", err)
	}
	if err := checkOutputPath(filepath.Join(dir, "r.csv")); err != nil {
		t.Errorf("a path that can be written: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the check left %d files behind", len(entries))
	}
	if err := checkOutputPath(dir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("a directory: %v", err)
	}
	if err := checkOutputPath(filepath.Join(dir, "missing", "r.csv")); err == nil || !strings.Contains(err.Error(), "--output") {
		t.Errorf("a missing directory: %v", err)
	}
	keep := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutputPath(keep); err != nil {
		t.Errorf("an existing file: %v", err)
	}
	if b, _ := os.ReadFile(keep); string(b) != "keep" {
		t.Errorf("the check changed the file: %q", b)
	}
}
