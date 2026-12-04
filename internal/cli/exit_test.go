package cli

import (
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func rep(p check.Posture) *check.Report {
	r := check.New("tls", "x:443")
	r.Posture = p
	return r
}

// repReq is a report whose --require verdict is status.
func repReq(p check.Posture, status check.Status) *check.Report {
	r := rep(p)
	r.Add(check.Result{ID: "TLS-REQUIRE", Title: "Required mode", Status: status})
	return r
}

func TestExitFor(t *testing.T) {
	pq, partial, classical, unknown := rep(check.PosturePQ), rep(check.PosturePartial), rep(check.PostureClassical), rep(check.PostureUnknown)
	cases := []struct {
		name    string
		reports []*check.Report
		failOn  string
		want    int
	}{
		{"all pq, gate on", []*check.Report{pq, pq}, "classical", ExitOK},
		{"classical violates classical gate", []*check.Report{pq, classical}, "classical", ExitThreshold},
		{"partial passes classical gate", []*check.Report{partial}, "classical", ExitOK},
		{"partial violates partial gate", []*check.Report{partial}, "partial", ExitThreshold},
		{"unknown under an active gate is 3, not a silent pass", []*check.Report{pq, unknown}, "classical", ExitUnknown},
		{"violation wins over unknown", []*check.Report{unknown, classical}, "classical", ExitThreshold},
		{"strict gate treats unknown as a violation", []*check.Report{unknown}, "unknown", ExitThreshold},
		{"no gate never fails", []*check.Report{classical, unknown}, "none", ExitOK},
		{"empty gate string never fails", []*check.Report{classical, unknown}, "", ExitOK},
		{"no reports", nil, "classical", ExitOK},

		// --require is its own gate: it does not depend on --fail-on.
		{"require met", []*check.Report{repReq(check.PosturePQ, check.Pass)}, "none", ExitOK},
		{"require not met, no --fail-on", []*check.Report{repReq(check.PosturePartial, check.Fail)}, "none", ExitThreshold},
		{"require not met, empty --fail-on", []*check.Report{repReq(check.PosturePartial, check.Fail)}, "", ExitThreshold},
		{"require undecided is 3 even without --fail-on", []*check.Report{repReq(check.PostureUnknown, check.Unknown)}, "none", ExitUnknown},
		{"a failed require wins over an undecided one", []*check.Report{repReq(check.PosturePQ, check.Unknown), repReq(check.PosturePQ, check.Fail)}, "none", ExitThreshold},
		{"a failed require wins over an undecided one, other order", []*check.Report{repReq(check.PosturePQ, check.Fail), repReq(check.PosturePQ, check.Unknown)}, "none", ExitThreshold},
		{"a posture violation wins over an undecided require", []*check.Report{repReq(check.PosturePQ, check.Unknown), classical}, "classical", ExitThreshold},
		{"a met require does not hide a posture violation", []*check.Report{repReq(check.PostureClassical, check.Pass)}, "classical", ExitThreshold},
		{"a met require leaves an unknown posture to --fail-on", []*check.Report{repReq(check.PostureUnknown, check.Pass)}, "classical", ExitUnknown},
		{"a met require with no gate is a pass", []*check.Report{repReq(check.PostureUnknown, check.Pass)}, "none", ExitOK},
		{"reports without --require are not affected by one that has it", []*check.Report{pq, repReq(check.PosturePQ, check.Pass)}, "none", ExitOK},
	}
	for _, c := range cases {
		if got := exitFor(c.reports, c.failOn); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}
