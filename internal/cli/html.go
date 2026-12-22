package cli

import (
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// The HTML report is one self-contained file: inline CSS, no script, no font, no
// image and no link to anywhere, and a Content-Security-Policy that forbids
// loading any of them. Report text comes from remote servers, so html/template
// escapes every value for the place it lands in, and the model below carries
// only text and small numbers.

// glyph is an icon that always comes with a text label: a status colour never
// carries meaning alone.
type glyph struct{ Class, Label, Icon string }

var statusGlyph = map[check.Status]glyph{
	check.Pass:    {"pass", "Pass", "✓"},
	check.Fail:    {"fail", "Fail", "✗"},
	check.Warn:    {"warn", "Warn", "▲"},
	check.Unknown: {"unknown", "Unknown", "?"},
	check.Info:    {"info", "Info", "i"},
}

var postureGlyph = map[check.Posture]glyph{
	check.PosturePQ:        {"pq", "Post-quantum", "✓"},
	check.PosturePartial:   {"partial", "Partial", "▲"},
	check.PostureClassical: {"classical", "Classical", "✗"},
	check.PostureUnknown:   {"unknown", "Unknown", "?"},
}

func statusOf(s check.Status) glyph {
	if g, ok := statusGlyph[s]; ok {
		return g
	}
	return glyph{"unknown", string(s), "?"}
}

func postureOf(p check.Posture) glyph {
	if g, ok := postureGlyph[p]; ok {
		return g
	}
	return glyph{"unknown", string(p), "?"}
}

type htmlTile struct {
	Glyph glyph
	Value int
}

type htmlSeg struct {
	Glyph glyph
	Count int
}

type htmlScorePart struct {
	Name, Detail string
	Points, Max  int
	Pct          int
	Level        string
}

type htmlScore struct {
	Total, Max int
	Grade      string
	Pct        int
	Level      string
	Parts      []htmlScorePart
	Notes      []string
}

type htmlResult struct {
	Glyph                      glyph
	ID, Subject, Title, Detail string
	Evidence, Policy, Fix, Raw string
}

type htmlReport struct {
	N                            int
	Service, Target              string
	IP, StartTLS, Mode, Fallback string
	Auth                         string
	Posture                      glyph
	Score                        *htmlScore
	Require                      string
	Results                      []htmlResult
	Notes                        []string
}

type htmlDoc struct {
	Version   string
	Generated string
	Total     int
	Tiles     []htmlTile
	Bar       []htmlSeg
	BarLabel  string // the accessible name of the split bar: every part and its count
	Require   *RequireSummary
	Reports   []htmlReport
}

// meterLevel is the severity colour of a meter: accent, then warning, then danger.
func meterLevel(pct int) string {
	switch {
	case pct >= 75:
		return "ok"
	case pct >= 50:
		return "warn"
	}
	return "bad"
}

func pctOf(n, max int) int {
	if max <= 0 || n <= 0 {
		return 0
	}
	if n >= max {
		return 100
	}
	return n * 100 / max
}

func buildScore(s *check.Score) *htmlScore {
	if s == nil {
		return nil
	}
	v := &htmlScore{Total: s.Total, Max: s.Max, Grade: s.Grade, Pct: pctOf(s.Total, s.Max), Notes: s.Notes}
	v.Level = meterLevel(v.Pct)
	for _, p := range s.Parts {
		pct := pctOf(p.Points, p.Max)
		v.Parts = append(v.Parts, htmlScorePart{Name: p.Name, Detail: p.Detail, Points: p.Points, Max: p.Max, Pct: pct, Level: meterLevel(pct)})
	}
	return v
}

func buildDoc(version string, generated time.Time, reps []*check.Report, verbose bool) htmlDoc {
	d := htmlDoc{Version: version, Generated: generated.UTC().Format("2006-01-02 15:04:05 UTC"), Total: len(reps)}
	sum := summarize(reps)
	d.Require = sum.Require
	var parts []string
	for _, c := range []struct {
		p check.Posture
		n int
	}{
		{check.PosturePQ, sum.PQ}, {check.PosturePartial, sum.Partial},
		{check.PostureClassical, sum.Classical}, {check.PostureUnknown, sum.Unknown},
	} {
		g := postureOf(c.p)
		d.Tiles = append(d.Tiles, htmlTile{Glyph: g, Value: c.n})
		if c.n > 0 {
			d.Bar = append(d.Bar, htmlSeg{Glyph: g, Count: c.n})
			parts = append(parts, fmt.Sprintf("%s %d", strings.ToLower(g.Label), c.n))
		}
	}
	d.BarLabel = "Targets by posture: " + strings.Join(parts, ", ")
	for i, r := range reps {
		hr := htmlReport{
			N: i + 1, Service: r.Service, Target: r.Target, IP: r.IP, StartTLS: r.StartTLS,
			Mode: r.Mode, Fallback: r.Fallback, Auth: r.Auth, Posture: postureOf(r.Posture),
			Score: buildScore(r.Score), Notes: r.Notes,
		}
		for _, res := range r.Results {
			row := htmlResult{Glyph: statusOf(res.Status), ID: res.ID, Subject: res.Subject, Title: res.Title,
				Detail: res.Detail, Evidence: res.Evidence, Policy: res.Policy}
			if res.Fix != "" && (res.Status == check.Fail || res.Status == check.Warn) {
				row.Fix = res.Fix
			}
			if res.Raw != "" && (verbose || res.Status == check.Unknown || res.Status == check.Fail) {
				row.Raw = res.Raw
			}
			if slices.Contains(requireIDs, res.ID) {
				hr.Require = statusOf(res.Status).Label
			}
			hr.Results = append(hr.Results, row)
		}
		d.Reports = append(d.Reports, hr)
	}
	return d
}

// writeHTML renders the reports as one self-contained HTML page. The reports
// must already be sanitized.
func writeHTML(w io.Writer, version string, reps []*check.Report, verbose bool) error {
	doc := buildDoc(version, time.Now(), reps, verbose)
	if err := htmlPage.Execute(w, doc); err != nil {
		return fmt.Errorf("html report: %w", err)
	}
	return nil
}

var htmlPage = template.Must(template.New("report").Parse(htmlTemplate))
