package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestWriteTextEvidencePolicyAndExplainHint(t *testing.T) {
	r := check.New("tls", "x:443")
	r.Posture = check.PosturePartial
	r.Add(check.Result{ID: "TLS-NSA-LIST", Title: "t", Status: check.Warn, Fix: "do x", Evidence: check.EvidenceDerived, Policy: "cnsa"})
	var quiet, loud bytes.Buffer
	writeText(&quiet, []*check.Report{r}, false, palette{})
	writeText(&loud, []*check.Report{r}, true, palette{})
	if strings.Contains(quiet.String(), "evidence:") {
		t.Fatal("evidence shown without -v")
	}
	if !strings.Contains(loud.String(), "evidence: derived") {
		t.Fatalf("evidence missing with -v:\n%s", loud.String())
	}
	for _, out := range []string{quiet.String(), loud.String()} {
		if !strings.Contains(out, "[policy:cnsa]") || !strings.Contains(out, "(pqprobe explain TLS-NSA-LIST)") {
			t.Fatalf("policy tag or explain hint missing:\n%s", out)
		}
	}
}
