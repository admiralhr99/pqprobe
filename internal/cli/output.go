package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Document is the stable JSON output schema.
type Document struct {
	Tool      string          `json:"tool"`
	Version   string          `json:"version"`
	Generated time.Time       `json:"generated"`
	Reports   []*check.Report `json:"reports"`
	Summary   Summary         `json:"summary"`
}

// Summary counts postures across reports. Require is present when at least one
// report carries a --require verdict.
type Summary struct {
	PQ        int             `json:"pq"`
	Partial   int             `json:"partial"`
	Classical int             `json:"classical"`
	Unknown   int             `json:"unknown"`
	Require   *RequireSummary `json:"require,omitempty"`
}

// requireIDs are the result IDs of the --require gates. The exit code, the
// summaries and the HTML report all read this list.
var requireIDs = []string{"TLS-REQUIRE", "SSH-REQUIRE", "IKE-REQUIRE"}

// RequireSummary counts the --require verdicts of a scan (requireIDs).
type RequireSummary struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}

func summarize(reps []*check.Report) Summary {
	var s Summary
	for _, r := range reps {
		switch r.Posture {
		case check.PosturePQ:
			s.PQ++
		case check.PosturePartial:
			s.Partial++
		case check.PostureClassical:
			s.Classical++
		default:
			s.Unknown++
		}
		for _, id := range requireIDs {
			if req := r.Find(id); req != nil {
				if s.Require == nil {
					s.Require = &RequireSummary{}
				}
				switch req.Status {
				case check.Pass:
					s.Require.Pass++
				case check.Fail:
					s.Require.Fail++
				default:
					s.Require.Unknown++
				}
			}
		}
	}
	return s
}

func writeJSON(w io.Writer, version string, reps []*check.Report) error {
	if reps == nil {
		reps = []*check.Report{}
	}
	doc := Document{Tool: "pqprobe", Version: version, Generated: time.Now().UTC(), Reports: reps, Summary: summarize(reps)}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

var statusTag = map[check.Status]string{
	check.Pass:    "PASS",
	check.Fail:    "FAIL",
	check.Warn:    "WARN",
	check.Unknown: "UNKN",
	check.Info:    "INFO",
}

// tagOf is the four-letter label of a status; an unexpected status is shown
// as it is, cut to four characters, rather than as an empty column.
func tagOf(s check.Status) string {
	if t, ok := statusTag[s]; ok {
		return t
	}
	t := strings.ToUpper(string(s))
	if r := []rune(t); len(r) > 4 {
		t = string(r[:4])
	}
	if t == "" {
		t = "????"
	}
	return t
}

// writeText prints the reports for a terminal. It expects text that has been
// through sanitized: fields that can hold several lines are flattened here
// where they sit on one line. p adds colour; columns are padded before they
// are painted, so the layout is the same with and without it.
func writeText(w io.Writer, reps []*check.Report, verbose bool, p palette) {
	for _, r := range reps {
		fmt.Fprintf(w, "%s  [posture: %s]\n", p.bold(fmt.Sprintf("== %s  %s", r.Service, r.Target)), p.posture(r.Posture, string(r.Posture)))
		if line := infoLine(r); line != "" {
			fmt.Fprintf(w, "   %s\n", line)
		}
		writeScore(w, r.Score, p)
		for _, res := range r.Results {
			fmt.Fprintf(w, "  %s  %-26s %s", p.status(res.Status, fmt.Sprintf("%-4s", tagOf(res.Status))), res.ID, res.Title)
			if res.Subject != "" && !strings.Contains(res.Title, res.Subject) {
				fmt.Fprintf(w, " [%s]", res.Subject)
			}
			if res.Detail != "" {
				fmt.Fprintf(w, " - %s", flat(res.Detail))
			}
			if res.Policy != "" {
				fmt.Fprintf(w, " [policy:%s]", res.Policy)
			}
			if !verbose && weakPass(res) {
				fmt.Fprintf(w, " %s", p.paint(fmt.Sprintf("[evidence: %s]", res.Evidence), sgrYellow))
			}
			fmt.Fprintln(w)
			if verbose && res.Evidence != "" {
				fmt.Fprintf(w, "        %s\n", p.dim("evidence: "+res.Evidence))
			}
			showRaw := res.Raw != "" && (verbose || res.Status == check.Unknown || res.Status == check.Fail)
			if showRaw {
				fmt.Fprintf(w, "        %s\n", p.dim("raw: "+oneLine(res.Raw)))
			}
			if res.Fix != "" && (res.Status == check.Fail || res.Status == check.Warn) {
				writeFix(w, res, p)
			}
		}
		for _, n := range r.Notes {
			fmt.Fprintf(w, "  %s %s\n", p.label("note:"), flat(n))
		}
		fmt.Fprintln(w)
	}
	s := summarize(reps)
	count := func(n int, po check.Posture) string {
		t := fmt.Sprintf("%d %s", n, po)
		if n == 0 {
			return t
		}
		return p.posture(po, t)
	}
	fmt.Fprintf(w, "%s %s, %s, %s, %s\n", p.bold("summary:"), count(s.PQ, check.PosturePQ), count(s.Partial, check.PosturePartial),
		count(s.Classical, check.PostureClassical), count(s.Unknown, check.PostureUnknown))
	if s.Require != nil {
		req := func(n int, st check.Status, word string) string {
			t := fmt.Sprintf("%d %s", n, word)
			if n == 0 {
				return t
			}
			return p.status(st, t)
		}
		fmt.Fprintf(w, "%s %s, %s, %s\n", p.bold("require:"), req(s.Require.Pass, check.Pass, "pass"),
			req(s.Require.Fail, check.Fail, "fail"), req(s.Require.Unknown, check.Unknown, "unknown"))
	}
}

// weakPass reports a pass that rests on less than a completed exchange: the
// server answered with a well-formed share, asked for the group in a
// HelloRetryRequest, or only listed the algorithm. The text report names the
// evidence on such a line even without -v, so a pass that was only observed
// never reads like one that was proven.
func weakPass(res check.Result) bool {
	if res.Status != check.Pass {
		return false
	}
	switch res.Evidence {
	case check.EvidenceKeyShare, check.EvidenceHRR, check.EvidenceSASelected, check.EvidenceAdvertised:
		return true
	}
	return false
}

// infoLine lists what a report knows about how the target was reached and how
// it behaves, as key=value pairs.
func infoLine(r *check.Report) string {
	var f []string
	for _, kv := range [][2]string{{"ip", r.IP}, {"starttls", r.StartTLS}, {"mode", r.Mode}, {"fallback", r.Fallback}, {"auth", r.Auth}} {
		if kv[1] != "" {
			f = append(f, kv[0]+"="+kv[1])
		}
	}
	return strings.Join(f, "  ")
}

func writeScore(w io.Writer, s *check.Score, p palette) {
	if s == nil {
		return
	}
	fmt.Fprintf(w, "  %s %d/%d (%s)\n", p.bold("score:"), s.Total, s.Max, p.grade(s.Grade))
	for _, part := range s.Parts {
		line := fmt.Sprintf("    %-24s %3d/%-3d %s", part.Name, part.Points, part.Max, flat(part.Detail))
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
	for _, n := range s.Notes {
		fmt.Fprintf(w, "    %s %s\n", p.label("note:"), flat(n))
	}
}

// writeFix prints a fix hint. A hint that spans lines (a configuration snippet)
// is indented under the first line, so a line of it can never pass for a line of
// the report.
func writeFix(w io.Writer, res check.Result, p palette) {
	const indent, label = "        ", "fix: "
	pad := strings.Repeat(" ", len(indent)+len(label))
	lines := strings.Split(strings.TrimRight(res.Fix, "\n"), "\n")
	for i, l := range lines {
		l = strings.TrimRight(l, " \t")
		if i == 0 {
			fmt.Fprintf(w, "%s%s %s", indent, p.label(strings.TrimSpace(label)), l)
		} else {
			fmt.Fprintf(w, "\n%s%s", pad, l)
		}
	}
	fmt.Fprintf(w, "  %s\n", p.dim("(pqprobe explain "+res.ID+")"))
}

// flat puts text on one line: every run of whitespace, newlines included,
// becomes one space.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// oneLine is flat, cut to 240 characters.
func oneLine(s string) string {
	s = flat(s)
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240]) + "..."
	}
	return s
}
