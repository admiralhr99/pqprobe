package cli

import (
	"testing"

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
