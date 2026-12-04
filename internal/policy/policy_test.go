package policy

import (
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func report(p check.Posture, rs ...check.Result) *check.Report {
	r := check.New("tls", "x:443")
	r.Posture = p
	for _, res := range rs {
		r.Add(res)
	}
	return r
}

func TestDefaultPolicyChangesNothing(t *testing.T) {
	r := report(check.PosturePQ, check.Result{ID: "TLS-NSA-LIST", Status: check.Info, Fix: "x"})
	if err := Apply("default", []*check.Report{r}); err != nil {
		t.Fatal(err)
	}
	if r.Posture != check.PosturePQ || r.Find("TLS-NSA-LIST").Status != check.Info || len(r.Notes) != 0 {
		t.Fatalf("default policy modified the report: %+v", r)
	}
}

func TestCNSAConvertsAdvisoryWithFixAndCapsPosture(t *testing.T) {
	r := report(check.PosturePQ,
		check.Result{ID: "TLS-NSA-LIST", Status: check.Info, Fix: "offer P-384 hybrid"},
		check.Result{ID: "TLS-CERT", Status: check.Info, Fix: "use P-384"},
	)
	if err := Apply("cnsa", []*check.Report{r}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"TLS-NSA-LIST", "TLS-CERT"} {
		res := r.Find(id)
		if res.Status != check.Warn || res.Policy != CNSA {
			t.Fatalf("%s not converted: %+v", id, res)
		}
	}
	if r.Posture != check.PosturePartial || len(r.Notes) != 1 {
		t.Fatalf("posture %s notes %v", r.Posture, r.Notes)
	}
}

func TestCNSALeavesAlignedAndUnrelatedResultsAlone(t *testing.T) {
	r := report(check.PosturePQ,
		check.Result{ID: "TLS-NSA-LIST", Status: check.Pass},                       // already aligned
		check.Result{ID: "TLS-CERT", Status: check.Info},                           // no Fix: key is not 256-bit
		check.Result{ID: "TLS-12-ACCEPTED", Status: check.Info, Fix: "not in set"}, // not a policy ID
	)
	_ = Apply("cnsa", []*check.Report{r})
	if r.Posture != check.PosturePQ || len(r.Notes) != 0 {
		t.Fatalf("aligned report was downgraded: %+v", r)
	}
	if r.Find("TLS-12-ACCEPTED").Status != check.Info {
		t.Fatal("non-policy ID converted")
	}
}

func TestCNSANeverRaisesOrTouchesOtherPostures(t *testing.T) {
	for _, p := range []check.Posture{check.PostureClassical, check.PostureUnknown, check.PosturePartial} {
		r := report(p, check.Result{ID: "SSH-KEX-NSA-LIST", Status: check.Info, Fix: "x"})
		_ = Apply("cnsa", []*check.Report{r})
		if r.Posture != p {
			t.Errorf("posture %s changed to %s", p, r.Posture)
		}
		if r.Find("SSH-KEX-NSA-LIST").Status != check.Warn {
			t.Errorf("posture %s: result not converted", p)
		}
	}
}

func TestUnknownPolicyIsAnError(t *testing.T) {
	if err := Apply("fips", nil); err == nil {
		t.Fatal("unknown policy accepted")
	}
	if Valid("fips") || !Valid("CNSA") || !Valid("") {
		t.Fatal("Valid wrong")
	}
}
