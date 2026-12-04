package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	a := &app{version: "test", out: &buf}
	root := a.rootCmd()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs(args)
	root.SetOut(&buf)
	root.SetErr(&buf)
	err := root.Execute()
	return buf.String(), err
}

func TestExplainCommand(t *testing.T) {
	out, err := runCLI(t, "explain", "TLS-12-RSA-KEX")
	if err != nil || !strings.Contains(out, "Why it matters") {
		t.Fatalf("explain: %v %q", err, out)
	}
	if _, err := runCLI(t, "explain", "NOPE"); err == nil {
		t.Fatal("unknown ID accepted")
	}
	list, err := runCLI(t, "explain")
	if err != nil || !strings.Contains(list, "TLS-KEX-NEGOTIATED") {
		t.Fatalf("list: %v", err)
	}
}

func TestUnknownPolicyRejected(t *testing.T) {
	if _, err := runCLI(t, "--policy", "fips", "explain"); err == nil {
		t.Fatal("unknown policy accepted")
	}
}

func TestExitCodeConvention(t *testing.T) {
	if ExitOK != 0 || ExitError != 1 || ExitThreshold != 2 || ExitUnknown != 3 {
		t.Fatalf("exit codes changed: %d %d %d %d", ExitOK, ExitError, ExitThreshold, ExitUnknown)
	}
}

func TestEmitAppliesPolicy(t *testing.T) {
	var buf bytes.Buffer
	a := &app{version: "test", out: &buf}
	a.o.policy = "cnsa"
	r := check.New("tls", "x:443")
	r.Posture = check.PosturePQ
	r.Add(check.Result{ID: "TLS-NSA-LIST", Status: check.Info, Fix: "x"})
	a.reports = []*check.Report{r}
	if err := a.emit(); err != nil {
		t.Fatal(err)
	}
	if r.Posture != check.PosturePartial {
		t.Fatalf("posture %s, want partial", r.Posture)
	}
}
