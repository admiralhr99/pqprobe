package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func failedKexReport() *check.Report {
	r := check.New("tls", "t:443")
	r.Posture = check.PostureClassical
	r.Add(check.Result{ID: "TLS-KEX-X25519MLKEM768", Status: check.Fail, Evidence: check.EvidenceAlert, Detail: "refused"})
	return r
}

func TestRunControlFallsBackToTheNextEndpoint(t *testing.T) {
	var tried []string
	probe := func(h string) error {
		tried = append(tried, h)
		if h == "a.example" {
			return errors.New("blocked")
		}
		return nil
	}
	r := failedKexReport()
	failed, ok := runControl(context.Background(), probe, []string{"a.example", "b.example", "c.example"}, []*check.Report{r})
	if !ok || len(failed) != 1 || strings.Join(tried, ",") != "a.example,b.example" {
		t.Fatalf("ok=%v failed=%v tried=%v", ok, failed, tried)
	}
	if r.Find("TLS-KEX-X25519MLKEM768").Status != check.Fail || r.Posture != check.PostureClassical {
		t.Fatal("a passing control must leave the findings alone")
	}
	note := strings.Join(r.Notes, " ")
	if !strings.Contains(note, "b.example completed") || !strings.Contains(note, "a.example failed: blocked") {
		t.Fatalf("note %q", note)
	}
}

func TestRunControlAllFail(t *testing.T) {
	r := failedKexReport()
	_, ok := runControl(context.Background(), func(h string) error { return errors.New("down") }, []string{"a.example", "b.example"}, []*check.Report{r})
	if ok || r.Find("TLS-KEX-X25519MLKEM768").Status != check.Unknown || r.Posture != check.PostureUnknown {
		t.Fatalf("ok=%v %+v", ok, r)
	}
	note := strings.Join(r.Notes, " ")
	if !strings.Contains(note, "a.example failed: down; b.example failed: down") || !strings.Contains(note, "--control-host") {
		t.Fatalf("note %q", note)
	}
}

func TestControlHosts(t *testing.T) {
	a, _, _ := testApp()
	if got := strings.Join(a.controlHosts(), ","); got != strings.Join(defaultControlHosts, ",") {
		t.Fatalf("default %s", got)
	}
	a.o.controlH = []string{"x.example, y.example", "z.example"}
	if got := strings.Join(a.controlHosts(), ","); got != "x.example,y.example,z.example" {
		t.Fatalf("%s", got)
	}
	if len(defaultControlHosts) < 2 {
		t.Fatal("the default needs endpoints of more than one operator")
	}
}
