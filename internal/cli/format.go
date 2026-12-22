package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// Output formats of --format.
const (
	formatText  = "text"
	formatJSON  = "json"
	formatJSONL = "jsonl"
	formatCSV   = "csv"
	formatHTML  = "html"
	formatCBOM  = "cbom"
	formatSARIF = "sarif"
	// formatCBOM16 is --format cbom with --cbom-version 1.6; it is not a
	// --format value of its own.
	formatCBOM16 = "cbom-1.6"
)

const formatList = "text|json|jsonl|csv|html|cbom|sarif"

// parseFormat validates --format; the empty string means text.
func parseFormat(s string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(s))
	switch f {
	case "":
		return formatText, nil
	case formatText, formatJSON, formatJSONL, formatCSV, formatHTML, formatCBOM, formatSARIF:
		return f, nil
	}
	return "", fmt.Errorf("unknown --format %q (use %s)", s, strings.ReplaceAll(formatList, "|", ", "))
}

// format resolves --format and its alias --json. The two may be given together
// only when they agree.
func (o opts) format() (string, error) {
	f, err := parseFormat(o.formatFlag)
	if err != nil {
		return "", err
	}
	if o.json {
		if o.formatFlag != "" && f != formatJSON {
			return "", fmt.Errorf("--json means --format json and conflicts with --format %s", f)
		}
		return formatJSON, nil
	}
	switch strings.TrimSpace(o.cbomVersion) {
	case "", cbomSpec17:
	case cbomSpec16:
		if f == formatCBOM {
			return formatCBOM16, nil
		}
	default:
		return "", fmt.Errorf("unknown --cbom-version %q (use %s or %s)", o.cbomVersion, cbomSpec17, cbomSpec16)
	}
	return f, nil
}

// sanitized returns copies of the reports in which every string is safe to print
// and to store. Reports carry text that came from remote servers (banners,
// certificate names, error text) and from input files; a control character in
// it would reach the terminal of whoever reads the report, a bidirectional
// override would reorder what they see, and a newline would let a server forge
// lines of a report. Fields that are one-liners lose their newlines; the
// fields that may span lines (details, fixes, raw text, notes) keep newlines
// and tabs, and the writers flatten or indent them.
func sanitized(reps []*check.Report) []*check.Report {
	one := func(s string) string { return safetext.Clean(s, 0) }
	many := func(s string) string { return safetext.CleanLines(s, 0) }
	manyAll := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = many(s)
		}
		return out
	}
	out := make([]*check.Report, 0, len(reps))
	for _, r := range reps {
		if r == nil {
			continue
		}
		c := *r
		c.Service, c.Target, c.IP, c.StartTLS = one(r.Service), one(r.Target), one(r.IP), one(r.StartTLS)
		c.Posture = check.Posture(one(string(r.Posture)))
		c.Mode, c.Fallback, c.Auth = one(r.Mode), one(r.Fallback), one(r.Auth)
		c.Notes = manyAll(r.Notes)
		c.Results = make([]check.Result, len(r.Results))
		for i, res := range r.Results {
			res.ID, res.Subject, res.Title = one(res.ID), one(res.Subject), one(res.Title)
			res.Status = check.Status(one(string(res.Status)))
			res.Evidence, res.Policy = one(res.Evidence), one(res.Policy)
			res.Detail, res.Fix, res.Raw = many(res.Detail), many(res.Fix), many(res.Raw)
			c.Results[i] = res
		}
		if r.TLS != nil {
			f := *r.TLS
			f.CipherSuite, f.CipherSuiteID = one(f.CipherSuite), one(f.CipherSuiteID)
			if r.TLS.Leaf != nil {
				l := *r.TLS.Leaf
				l.Subject, l.Issuer, l.Serial = one(l.Subject), one(l.Issuer), one(l.Serial)
				l.NotBefore, l.NotAfter, l.SHA256, l.SPKISHA256 = one(l.NotBefore), one(l.NotAfter), one(l.SHA256), one(l.SPKISHA256)
				l.KeyAlg, l.SigAlg = one(l.KeyAlg), one(l.SigAlg)
				f.Leaf = &l
			}
			c.TLS = &f
		}
		if r.Origin != nil {
			o := *r.Origin
			o.File = one(o.File)
			c.Origin = &o
		}
		if r.Score != nil {
			s := *r.Score
			s.Grade = one(s.Grade)
			s.Notes = manyAll(r.Score.Notes)
			s.Parts = make([]check.ScorePart, len(r.Score.Parts))
			for i, p := range r.Score.Parts {
				p.Name, p.Detail = one(p.Name), many(p.Detail)
				s.Parts[i] = p
			}
			c.Score = &s
		}
		out = append(out, &c)
	}
	return out
}

// render writes the reports in the format, without colour.
func render(w io.Writer, format, version string, reps []*check.Report, verbose bool) error {
	return renderColor(w, format, version, reps, verbose, palette{})
}

// renderColor is render with a palette for the text format; the other formats
// never carry escape sequences. It is the one place that output passes
// through: the text is sanitized here, whatever the format.
func renderColor(w io.Writer, format, version string, reps []*check.Report, verbose bool, p palette) error {
	reps = sanitized(reps)
	switch format {
	case formatJSON:
		return writeJSON(w, version, reps)
	case formatJSONL:
		return writeJSONL(w, version, reps)
	case formatCSV:
		return writeCSV(w, reps)
	case formatHTML:
		return writeHTML(w, version, reps, verbose)
	case formatCBOM:
		return writeCBOM(w, version, cbomSpec17, reps)
	case formatCBOM16:
		return writeCBOM(w, version, cbomSpec16, reps)
	case formatSARIF:
		wd, _ := os.Getwd()
		return writeSARIF(w, version, reps, wd)
	case formatText, "":
		writeText(w, reps, verbose, p)
		return nil
	}
	return fmt.Errorf("unknown format %q", format)
}

// jsonlLine is one line of --format jsonl: a report with the fields that say
// who wrote it and when, so a line stands on its own in a log pipeline.
type jsonlLine struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	*check.Report
}

func writeJSONL(w io.Writer, version string, reps []*check.Report) error {
	gen := time.Now().UTC()
	enc := json.NewEncoder(w)
	for _, r := range reps {
		if err := enc.Encode(jsonlLine{Tool: "pqprobe", Version: version, Generated: gen, Report: r}); err != nil {
			return err
		}
	}
	return nil
}

// csvHeader names the columns of --format csv: one row per result, with the
// facts of its report repeated on every row so a row filters and sorts alone.
var csvHeader = []string{
	"target", "ip", "service", "starttls", "posture", "auth", "mode", "fallback", "score", "grade",
	"id", "subject", "title", "status", "evidence", "policy", "detail", "fix", "raw",
}

// csvCell neutralizes a cell that a spreadsheet would take for a formula. A
// scan reads text from servers it does not control: without this, a banner
// that starts with "=" would run in the analyst's spreadsheet. The first
// character that is not white space decides, because some importers trim
// leading spaces before they look for a formula; the fullwidth forms of the
// formula characters count too, and a cell that starts with a tab, CR or LF is
// always prefixed.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '\t', '\r', '\n':
		return "'" + s
	}
	t := strings.TrimLeftFunc(s, unicode.IsSpace)
	if t == "" {
		return s
	}
	switch r, _ := utf8.DecodeRuneInString(t); r {
	case '=', '+', '-', '@', '\uFF1D', '\uFF0B', '\uFF0D', '\uFF20':
		return "'" + s
	}
	return s
}

func writeCSV(w io.Writer, reps []*check.Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, r := range reps {
		score, grade := "", ""
		if r.Score != nil {
			score, grade = strconv.Itoa(r.Score.Total), r.Score.Grade
		}
		base := []string{r.Target, r.IP, r.Service, r.StartTLS, string(r.Posture), r.Auth, r.Mode, r.Fallback, score, grade}
		results := r.Results
		if len(results) == 0 {
			results = []check.Result{{}} // a report without results still has a row
		}
		for _, res := range results {
			row := append(append([]string{}, base...),
				res.ID, res.Subject, res.Title, string(res.Status), res.Evidence, res.Policy, res.Detail, res.Fix, res.Raw)
			for i := range row {
				row[i] = csvCell(row[i])
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// writeOutput sends the rendered report to path, or to w when path is empty. A
// file is written beside its destination and renamed into place, so an
// interrupted or failed write never leaves half a report, or destroys the
// report that was there. The file is private to the user: a report maps a
// network.
func writeOutput(path string, w io.Writer, fn func(io.Writer) error) error {
	if path == "" {
		return fn(w)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pqprobe-*")
	if err != nil {
		return fmt.Errorf("output: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	if err := fn(tmp); err != nil {
		return fmt.Errorf("output %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("output %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	ok = true
	return nil
}

// checkOutputPath fails early when the report could not be written: a scan
// can run for a long time, and its results must not be lost to a typo in -o.
func checkOutputPath(path string) error {
	if path == "" {
		return nil
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return fmt.Errorf("--output %s is a directory", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pqprobe-check-*")
	if err != nil {
		return fmt.Errorf("--output: %w", err)
	}
	name := tmp.Name()
	_ = tmp.Close()
	return os.Remove(name)
}
