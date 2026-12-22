package cli

import (
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

// SSH-REQUIRE gates the exit code the way TLS-REQUIRE does.
func TestExitForSSHRequire(t *testing.T) {
	rep := func(s check.Status) []*check.Report {
		r := check.New("ssh", "h:22")
		r.Posture = check.PosturePQ
		r.Add(check.Result{ID: "SSH-REQUIRE", Title: "cnsa2", Status: s})
		return []*check.Report{r}
	}
	for s, want := range map[check.Status]int{check.Pass: ExitOK, check.Fail: ExitThreshold, check.Unknown: ExitUnknown} {
		if got := exitFor(rep(s), ""); got != want {
			t.Errorf("SSH-REQUIRE %s: exit %d, want %d", s, got, want)
		}
	}
	a, _, _ := testApp()
	for req, want := range map[string]string{"cnsa2": sshprobe.RequireCNSA2, "hybrid": "", "pq-only": "", "": ""} {
		a.o.require = req
		if got := a.sshRequirement(); got != want {
			t.Errorf("--require %q: ssh gets %q, want %q", req, got, want)
		}
	}
	if _, err := tlsprobe.ParseRequire("cnsa"); err == nil {
		t.Error("cnsa (the policy name) must not pass as a --require value")
	}
}

// SSH-REQUIRE is counted in the JSON, text and HTML summaries and shown in the
// HTML report card metadata just like TLS-REQUIRE.
func TestSSHRequireInSummariesAndHTML(t *testing.T) {
	p := check.New("ssh", "ok.example:22")
	p.Posture = check.PosturePQ
	p.Add(check.Result{ID: "SSH-REQUIRE", Title: "Required: CNSA 2.0", Status: check.Pass})
	f := check.New("ssh", "bad.example:22")
	f.Posture = check.PostureClassical
	f.Add(check.Result{ID: "SSH-REQUIRE", Title: "Required: CNSA 2.0", Status: check.Fail})
	u := check.New("ssh", "unk.example:22")
	u.Posture = check.PostureUnknown
	u.Add(check.Result{ID: "SSH-REQUIRE", Title: "Required: CNSA 2.0", Status: check.Unknown})

	reps := []*check.Report{p, f, u}
	sum := summarize(reps)
	if sum.Require == nil || sum.Require.Pass != 1 || sum.Require.Fail != 1 || sum.Require.Unknown != 1 {
		t.Fatalf("summarize(SSH-REQUIRE) = %+v, want 1 pass, 1 fail, 1 unknown", sum.Require)
	}
	doc := buildDoc("test", time.Now(), reps, false)
	if doc.Require == nil || doc.Require.Pass != 1 || doc.Require.Fail != 1 || doc.Require.Unknown != 1 {
		t.Fatalf("HTML summary require = %+v", doc.Require)
	}
	wantBadges := []string{"Pass", "Fail", "Unknown"}
	for i, want := range wantBadges {
		if doc.Reports[i].Require != want {
			t.Errorf("HTML report %d require badge = %q, want %q", i, doc.Reports[i].Require, want)
		}
	}
}

func TestJSONAndCBOMVersionValidation(t *testing.T) {
	o := opts{json: true, cbomVersion: "bogus"}
	if _, err := o.format(); err == nil {
		t.Error("--json must still reject an invalid --cbom-version")
	}
}
