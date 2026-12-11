package tlsprobe

import (
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

func TestDecideMode(t *testing.T) {
	const (
		acc = check.FallbackAccepted
		ref = check.FallbackRefused
		unk = check.FallbackUnknown
	)
	cases := []struct {
		name                               string
		posture                            check.Posture
		hybrid, pure, negHybrid, negFailed bool
		fallback                           string
		want                               string
	}{
		{"nothing post-quantum", check.PostureClassical, false, false, false, false, acc, check.ModeClassicalOnly},
		{"classical posture wins over a stale fallback", check.PostureClassical, false, false, false, false, unk, check.ModeClassicalOnly},
		{"hybrid accepted, classical refused", check.PosturePQ, true, false, true, false, ref, check.ModeHybridRequired},
		{"hybrid and pure accepted, classical refused", check.PosturePQ, true, true, true, false, ref, check.ModeHybridRequired},
		{"only pure accepted, classical refused", check.PosturePQ, false, true, false, false, ref, check.ModePurePQRequired},
		{"hybrid accepted, default client got it", check.PosturePQ, true, false, true, false, acc, check.ModeHybridPreferred},
		{"hybrid accepted, default client stayed classical", check.PosturePartial, true, false, false, false, acc, check.ModeClassicalPreferred},
		{"only pure accepted, default client classical", check.PosturePartial, false, true, false, false, acc, check.ModeClassicalPreferred},
		{"default client failed, so its choice is unknown", check.PosturePQ, true, false, false, true, acc, check.ModeUnknown},
		{"fallback undetermined", check.PosturePQ, true, false, true, false, unk, check.ModeUnknown},
		{"unknown posture", check.PostureUnknown, false, false, false, false, unk, check.ModeUnknown},
	}
	for _, c := range cases {
		got := decideMode(c.posture, c.hybrid, c.pure, c.negHybrid, c.negFailed, c.fallback)
		if got != c.want {
			t.Errorf("%s: mode %s, want %s", c.name, got, c.want)
		}
	}
}

func TestFallbackOf(t *testing.T) {
	t13 := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13}}
	t12 := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS12}}
	refusedCtrl := outcome{err: errors.New("remote error: tls: handshake failure")}
	noT12 := outcome{err: errors.New("remote error: tls: protocol version not supported")}
	cases := []struct {
		name      string
		ctrl, t12 outcome
		confirm   rawOutcome
		ran, seen bool
		only12    bool
		want      string
	}{
		{"X25519-only TLS 1.3 client served", t13, noT12, rawOutcome{}, false, true, false, check.FallbackAccepted},
		{"TLS 1.2-only server", refusedCtrl, t12, rawOutcome{}, false, false, true, check.FallbackAccepted},
		{"X25519 refused, other classical groups served", refusedCtrl, noT12, pickedOnly(rawtls.GroupSecp256r1), true, true, false, check.FallbackAccepted},
		{"X25519 refused, P-384 requested by HelloRetryRequest", refusedCtrl, noT12, retryFor(rawtls.GroupSecp384r1, false), true, true, false, check.FallbackAccepted},
		{"every classical group refused", refusedCtrl, noT12, alertOf(40), true, true, false, check.FallbackRefused},
		{"confirmation got no answer", refusedCtrl, noT12, timedOut(), true, true, false, check.FallbackUnknown},
		{"confirmation not run", refusedCtrl, noT12, rawOutcome{}, false, true, false, check.FallbackUnknown},
		{"refused but no TLS 1.3 handshake to compare against", refusedCtrl, noT12, alertOf(40), true, false, false, check.FallbackUnknown},
		{"control timed out", outcome{err: errors.New("i/o timeout")}, noT12, rawOutcome{}, false, true, false, check.FallbackUnknown},
	}
	for _, c := range cases {
		got, detail := fallbackOf(c.ctrl, c.t12, c.confirm, c.ran, c.seen, c.only12)
		if got != c.want || detail == "" {
			t.Errorf("%s: fallback %q (%s), want %q", c.name, got, detail, c.want)
		}
	}
}

func TestRequireResult(t *testing.T) {
	type want struct{ hybrid, pqOnly check.Status }
	cases := map[string]want{
		check.ModeHybridPreferred:    {check.Pass, check.Fail},
		check.ModeHybridRequired:     {check.Pass, check.Pass},
		check.ModePurePQRequired:     {check.Fail, check.Pass},
		check.ModeClassicalPreferred: {check.Fail, check.Fail},
		check.ModeClassicalOnly:      {check.Fail, check.Fail},
		check.ModeUnknown:            {check.Unknown, check.Unknown},
	}
	for mode, w := range cases {
		for req, status := range map[string]check.Status{RequireHybrid: w.hybrid, RequirePQOnly: w.pqOnly} {
			got := requireResult(req, mode)
			if got.ID != "TLS-REQUIRE" || got.Status != status {
				t.Errorf("--require %s with mode %s: %s, want %s (%s)", req, mode, got.Status, status, got.Detail)
			}
			if got.Status == check.Fail && got.Fix == "" {
				t.Errorf("--require %s with mode %s: a failure needs a fix", req, mode)
			}
			if got.Status == check.Unknown && got.Evidence != "" {
				t.Errorf("--require %s with mode %s: unknown carries evidence %q", req, mode, got.Evidence)
			}
		}
	}
}

func TestModeResultText(t *testing.T) {
	res := modeResult(check.ModeHybridRequired, check.FallbackRefused, "classical groups are refused", false)
	if res.ID != "TLS-MODE" || res.Status != check.Info {
		t.Fatalf("unexpected result %+v", res)
	}
	for _, want := range []string{"hybrid-required", "classical-refused", "classical groups are refused"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail %q lacks %q", res.Detail, want)
		}
	}
	if res.Evidence != check.EvidenceComparison {
		t.Errorf("a known fallback is a comparison, got %q", res.Evidence)
	}
	if res := modeResult(check.ModeUnknown, check.FallbackUnknown, "x", false); res.Evidence != check.EvidenceDerived {
		t.Errorf("an unknown fallback leaves the mode derived, got %q", res.Evidence)
	}
	if res := modeResult(check.ModeClassicalOnly, check.FallbackAccepted, "x", true); !strings.Contains(res.Detail, "no TLS 1.3") {
		t.Errorf("TLS 1.2-only is mentioned: %q", res.Detail)
	}
}

func TestApplyControlFailureResetsNegativeVerdicts(t *testing.T) {
	r := check.New("tls", "x:443")
	r.Posture, r.Mode, r.Fallback = check.PosturePQ, check.ModeHybridRequired, check.FallbackRefused
	r.Add(check.Result{ID: "TLS-MODE", Status: check.Info, Detail: "hybrid-required", Evidence: check.EvidenceComparison})
	r.Add(check.Result{ID: "TLS-REQUIRE", Status: check.Pass, Detail: "ok", Evidence: check.EvidenceDerived, Fix: "x"})
	r.Add(check.Result{ID: "TLS-HRR-FORCED", Status: check.Warn, Detail: "refused", Evidence: check.EvidenceAlert, Fix: "x"})
	r.Add(check.Result{ID: "TLS-LARGE-CH", Status: check.Warn, Detail: "dropped", Evidence: check.EvidenceComparison, Fix: "x"})
	r.Add(check.Result{ID: "TLS-SPLIT-CH", Status: check.Warn, Detail: "dropped", Evidence: check.EvidenceComparison, Fix: "x"})
	r.Add(check.Result{ID: "TLS-10-ACCEPTED", Status: check.Pass, Detail: "refused", Evidence: check.EvidenceAlert})
	r.Add(check.Result{ID: "TLS-11-ACCEPTED", Status: check.Warn, Detail: "accepted", Evidence: check.EvidenceServerHello, Fix: "x"})
	r.Add(check.Result{ID: "TLS-GROUP-PREF", Status: check.Pass, Detail: "ok", Evidence: check.EvidenceKeyShare})

	ApplyControlFailure(r, errors.New("boom"))

	if r.Mode != check.ModeUnknown || r.Fallback != check.FallbackUnknown {
		t.Errorf("mode %q fallback %q, want both unknown", r.Mode, r.Fallback)
	}
	if !strings.Contains(r.Find("TLS-MODE").Detail, "control endpoint failed") || r.Find("TLS-MODE").Evidence != "" {
		t.Errorf("TLS-MODE not reset: %+v", r.Find("TLS-MODE"))
	}
	for _, id := range []string{"TLS-REQUIRE", "TLS-HRR-FORCED", "TLS-LARGE-CH", "TLS-SPLIT-CH", "TLS-10-ACCEPTED"} {
		res := r.Find(id)
		if res.Status != check.Unknown || res.Evidence != "" || res.Fix != "" || !strings.Contains(res.Detail, "control endpoint failed") {
			t.Errorf("%s not downgraded cleanly: %+v", id, res)
		}
	}
	if r.Find("TLS-11-ACCEPTED").Status != check.Warn {
		t.Error("an accepted legacy version is positive evidence and must stay")
	}
	if r.Find("TLS-GROUP-PREF").Status != check.Pass {
		t.Error("results that rest on completed handshakes must stay")
	}
}

func TestApplyControlFailureKeepsPositiveModes(t *testing.T) {
	r := check.New("tls", "x:443")
	r.Posture, r.Mode, r.Fallback = check.PosturePQ, check.ModeHybridPreferred, check.FallbackAccepted
	r.Add(check.Result{ID: "TLS-MODE", Status: check.Info, Detail: "hybrid-preferred"})
	r.Add(check.Result{ID: "TLS-REQUIRE", Status: check.Pass, Detail: "ok"})
	ApplyControlFailure(r, errors.New("boom"))
	if r.Mode != check.ModeHybridPreferred || r.Fallback != check.FallbackAccepted {
		t.Errorf("a mode built from completed handshakes must survive: %q %q", r.Mode, r.Fallback)
	}
	if r.Find("TLS-REQUIRE").Status != check.Pass {
		t.Error("TLS-REQUIRE resting on positive evidence must stay")
	}
}

func TestRelyOnRefusal(t *testing.T) {
	for mode, want := range map[string]bool{
		check.ModeClassicalOnly: true, check.ModeHybridRequired: true, check.ModePurePQRequired: true,
		check.ModeHybridPreferred: false, check.ModeClassicalPreferred: false, check.ModeUnknown: false, "": false,
	} {
		if got := relyOnRefusal(mode); got != want {
			t.Errorf("relyOnRefusal(%q) = %v, want %v", mode, got, want)
		}
	}
}
