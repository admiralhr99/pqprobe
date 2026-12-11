package tlsprobe

import (
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

const wireTLS13 = 0x0304

// Fabricated outcomes: the builders in deep.go are pure functions of what the
// probes saw, so every branch can be reached without a server.

func completedOn(g uint16) rawOutcome { // a handshake whose server Finished verified
	return rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, Group: g, KeyExchangeOK: true, ShareLen: 1120}}
}

func pickedOnly(g uint16) rawOutcome { // a ServerHello, nothing verified
	return rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, Group: g}}
}

func retryFor(g uint16, completed bool) rawOutcome { // HelloRetryRequest naming g
	o := &rawtls.Outcome{HRR: true, HRRGroup: g}
	if completed {
		o.Version, o.Group, o.KeyExchangeOK = wireTLS13, g, true
	}
	return rawOutcome{out: o}
}

func alertOf(desc byte) rawOutcome {
	return rawOutcome{out: &rawtls.Outcome{Alert: &rawtls.Alert{Level: 2, Desc: desc}}}
}

func timedOut() rawOutcome { return rawOutcome{err: os.ErrDeadlineExceeded} }

func TestPureResult(t *testing.T) {
	g := rawtls.GroupMLKEM768
	cases := []struct {
		name   string
		ro     rawOutcome
		seen   bool
		only12 bool
		want   check.Status
		ev     string
	}{
		{"accepted", completedOn(g), true, false, check.Pass, check.EvidenceHandshake},
		{"selected but Finished not verified", pickedOnly(g), true, false, check.Warn, check.EvidenceKeyShare},
		{"another group answered", completedOn(rawtls.GroupX25519), true, false, check.Unknown, ""},
		{"refused, TLS 1.3 seen elsewhere", alertOf(40), true, false, check.Info, check.EvidenceAlert},
		{"refused, nothing else completed", alertOf(40), false, false, check.Unknown, ""},
		{"timeout", timedOut(), true, false, check.Unknown, ""},
		{"TLS 1.2-only server", alertOf(70), false, true, check.Info, check.EvidenceDerived},
	}
	for _, c := range cases {
		got := pureResult("TLS-PURE-MLKEM768", g, c.ro, c.seen, c.only12)
		if got.Status != c.want || got.Evidence != c.ev {
			t.Errorf("%s: status %s evidence %q, want %s %q (%s)", c.name, got.Status, got.Evidence, c.want, c.ev, got.Detail)
		}
	}
	if r := pureResult("TLS-PURE-MLKEM768", g, pickedOnly(g), true, false); r.Fix == "" {
		t.Error("a selected-but-broken exchange needs a fix hint")
	}
}

func TestPrefResult(t *testing.T) {
	hy, x := rawtls.GroupX25519MLKEM768, rawtls.GroupX25519
	cases := []struct {
		name string
		a, b rawOutcome // a: hybrid listed first, b: x25519 listed first
		want check.Status
		sub  string
	}{
		{"hybrid wins in both orders", pickedOnly(hy), pickedOnly(hy), check.Pass, "whichever order"},
		{"x25519 wins in both orders", pickedOnly(x), pickedOnly(x), check.Warn, "ranks classical groups above"},
		{"server follows the client", pickedOnly(hy), pickedOnly(x), check.Info, "follows the client's order"},
		{"server picks the group listed last", pickedOnly(x), pickedOnly(hy), check.Warn, "lists last"},
		{"a HelloRetryRequest counts as a choice", retryFor(hy, false), pickedOnly(hy), check.Pass, "whichever order"},
		{"one probe got no answer", pickedOnly(hy), timedOut(), check.Unknown, "inconclusive"},
		{"one probe was refused", alertOf(40), pickedOnly(hy), check.Unknown, "inconclusive"},
	}
	for _, c := range cases {
		got := prefResult(hy, c.a, c.b)
		if got.Status != c.want || !strings.Contains(got.Detail, c.sub) {
			t.Errorf("%s: %s %q, want %s containing %q", c.name, got.Status, got.Detail, c.want, c.sub)
		}
		if got.Status == check.Warn && got.Fix == "" {
			t.Errorf("%s: a warning needs a fix", c.name)
		}
		if got.Status == check.Unknown && got.Evidence != "" {
			t.Errorf("%s: unknown must carry no evidence, got %q", c.name, got.Evidence)
		}
	}
}

func TestHRRResult(t *testing.T) {
	hy := rawtls.GroupX25519MLKEM768
	cases := []struct {
		name string
		ro   rawOutcome
		want check.Status
		ev   string
	}{
		{"upgrade completes", retryFor(hy, true), check.Pass, check.EvidenceHandshake},
		{"upgrade requested but retry fails", retryFor(hy, false), check.Warn, check.EvidenceHRR},
		{"HelloRetryRequest for another group", retryFor(rawtls.GroupSecp384r1, false), check.Info, check.EvidenceHRR},
		{"x25519 share used, no upgrade", pickedOnly(rawtls.GroupX25519), check.Info, check.EvidenceKeyShare},
		{"timeout", timedOut(), check.Unknown, ""},
		{"alert", alertOf(40), check.Unknown, ""},
	}
	for _, c := range cases {
		got := hrrResult(hy, c.ro)
		if got.Status != c.want || got.Evidence != c.ev {
			t.Errorf("%s: %s %q, want %s %q", c.name, got.Status, got.Evidence, c.want, c.ev)
		}
	}
}

func TestHRRForcedResult(t *testing.T) {
	hy := rawtls.GroupX25519MLKEM768
	cases := []struct {
		name string
		ro   rawOutcome
		want check.Status
	}{
		{"retry completes", retryFor(hy, true), check.Pass},
		{"retry fails", retryFor(hy, false), check.Warn},
		{"refused: no HelloRetryRequest support", alertOf(40), check.Warn},
		{"protocol_version alert is not a refusal of the hello", alertOf(70), check.Unknown},
		{"timeout", timedOut(), check.Unknown},
	}
	for _, c := range cases {
		got := hrrForcedResult(hy, c.ro)
		if got.Status != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.Status, got.Detail, c.want)
		}
		if got.Status == check.Warn && got.Fix == "" {
			t.Errorf("%s: a warning needs a fix", c.name)
		}
	}
}

func TestMLDSAResult(t *testing.T) {
	signed := func(scheme uint16) rawOutcome {
		return rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, Group: rawtls.GroupX25519, KeyExchangeOK: true, SigScheme: scheme, SigCheck: rawtls.SigCheckVerified}}
	}
	unchecked := signed(rawtls.SigMLDSA65)
	unchecked.out.SigCheck, unchecked.out.SigCheckErr = rawtls.SigCheckUnsupported, "no verifier"
	forged := signed(rawtls.SigMLDSA65)
	forged.out.SigCheck, forged.out.SigCheckErr = rawtls.SigCheckFailed, "mldsa65 signature does not verify"
	cases := []struct {
		name   string
		ro     rawOutcome
		seen   bool
		only12 bool
		want   check.Status
		sub    string
	}{
		{"ML-DSA handshake", signed(rawtls.SigMLDSA65), true, false, check.Pass, "verified with the certificate's ML-DSA key"},
		{"ML-DSA handshake, signature not checked", unchecked, true, false, check.Pass, "was not verified"},
		{"ML-DSA handshake, signature does not verify", forged, true, false, check.Warn, "does not verify"},
		{"completed with a classical signature", signed(rawtls.SigECDSAP256SHA256), true, false, check.Info, "ecdsa_secp256r1_sha256"},
		{"refused, TLS 1.3 seen", alertOf(40), true, false, check.Info, "expected today"},
		{"refused, nothing seen", alertOf(40), false, false, check.Unknown, "inconclusive"},
		{"TLS 1.2-only server", alertOf(70), false, true, check.Info, "no TLS 1.3"},
	}
	for _, c := range cases {
		got := mldsaResult(c.ro, c.seen, c.only12)
		if got.Status != c.want || !strings.Contains(got.Detail, c.sub) {
			t.Errorf("%s: %s %q, want %s containing %q", c.name, got.Status, got.Detail, c.want, c.sub)
		}
	}
}

func TestLargeCHResult(t *testing.T) {
	okCtrl := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13}}
	badCtrl := outcome{err: errors.New("remote error: tls: handshake failure")}
	padded := rawOutcome{out: &rawtls.Outcome{CHBytes: 1900, Version: wireTLS13, Group: rawtls.GroupX25519}}
	hybridSilent := outcome{err: os.ErrDeadlineExceeded}
	hybridOK := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}}

	cases := []struct {
		name string
		ctrl outcome
		big  rawOutcome
		hy   outcome
		want check.Status
		sub  string
	}{
		{"padded hello answered", okCtrl, padded, hybridOK, check.Pass, "1900 bytes"},
		{"padded hello dropped while the control passed", okCtrl, timedOut(), hybridSilent, check.Warn, "as large as a hybrid one"},
		{"padded hello reset", okCtrl, rawOutcome{err: errors.New("read: connection reset by peer")}, hybridSilent, check.Warn, "no TLS answer"},
		{"no baseline", badCtrl, timedOut(), hybridSilent, check.Unknown, "no baseline"},
		{"padded hello refused with an alert", okCtrl, alertOf(40), hybridOK, check.Info, "policy refusal"},
		{"size does not explain a failed hybrid probe", okCtrl, padded, hybridSilent, check.Info, "size does not explain"},
		{"unexpected error", okCtrl, rawOutcome{err: errors.New("boom")}, hybridOK, check.Unknown, "inconclusive"},
	}
	for _, c := range cases {
		got := largeCHResult(c.ctrl.state != nil, c.big, c.hy, true)
		if got.Status != c.want || !strings.Contains(got.Detail, c.sub) {
			t.Errorf("%s: %s %q, want %s containing %q", c.name, got.Status, got.Detail, c.want, c.sub)
		}
		if got.Status == check.Warn && got.Fix == "" {
			t.Errorf("%s: a warning needs a fix", c.name)
		}
	}
}

func TestSplitCHResult(t *testing.T) {
	answered := rawOutcome{out: &rawtls.Outcome{CHBytes: 1900, Version: wireTLS13, Group: rawtls.GroupX25519}}
	cases := []struct {
		name       string
		big, split rawOutcome
		want       check.Status
		sub        string
	}{
		{"split hello answered like the unsplit one", answered, answered, check.Pass, "as the same hello in one record was"},
		{"split hello dropped, unsplit one answered", answered, timedOut(), check.Warn, "cannot reassemble"},
		{"split hello answered with decode_error, unsplit one answered", answered, alertOf(50), check.Warn, "decode_error(50)"},
		{"split hello refused, unsplit one answered", answered, alertOf(40), check.Warn, "RFC 8446"},
		{"only the split hello answered", timedOut(), answered, check.Info, "drops large records"},
		{"no control: the unsplit hello failed too", timedOut(), timedOut(), check.Unknown, "no control"},
		{"no control: the unsplit hello was refused", alertOf(40), timedOut(), check.Unknown, "no control"},
		{"unexpected error", answered, rawOutcome{err: errors.New("boom")}, check.Unknown, "inconclusive"},
	}
	for _, c := range cases {
		got := splitCHResult(c.big, c.split)
		if got.ID != "TLS-SPLIT-CH" || got.Status != c.want || !strings.Contains(got.Detail, c.sub) {
			t.Errorf("%s: %s %s %q, want %s containing %q", c.name, got.ID, got.Status, got.Detail, c.want, c.sub)
		}
		if got.Status == check.Warn && got.Fix == "" {
			t.Errorf("%s: a warning needs a fix", c.name)
		}
	}
}

func TestLegacyResult(t *testing.T) {
	hello := func(v uint16, accepted bool) legacyOutcome {
		return legacyOutcome{out: &rawtls.LegacyOutcome{Accepted: accepted, ServerVersion: v}}
	}
	alert := func(desc byte) legacyOutcome {
		return legacyOutcome{out: &rawtls.LegacyOutcome{Alert: &rawtls.Alert{Level: 2, Desc: desc}}}
	}
	cases := []struct {
		name    string
		version uint16
		lo      legacyOutcome
		want    check.Status
		ev      string
	}{
		{"TLS 1.0 accepted", rawtls.VersionTLS10, hello(rawtls.VersionTLS10, true), check.Warn, check.EvidenceServerHello},
		{"TLS 1.1 accepted", rawtls.VersionTLS11, hello(rawtls.VersionTLS11, true), check.Warn, check.EvidenceServerHello},
		{"SSL 3.0 accepted", rawtls.VersionSSL30, hello(rawtls.VersionSSL30, true), check.Fail, check.EvidenceServerHello},
		{"refused with protocol_version", rawtls.VersionTLS10, alert(70), check.Pass, check.EvidenceAlert},
		{"refused with handshake_failure", rawtls.VersionTLS11, alert(40), check.Pass, check.EvidenceAlert},
		{"answered with a higher version", rawtls.VersionTLS10, hello(0x0303, false), check.Pass, check.EvidenceServerHello},
		{"timeout", rawtls.VersionTLS10, legacyOutcome{err: os.ErrDeadlineExceeded}, check.Unknown, ""},
		{"unrelated alert", rawtls.VersionTLS10, alert(80), check.Unknown, ""},
		{"not probed", rawtls.VersionTLS10, legacyOutcome{err: errSkipped}, check.Unknown, ""},
	}
	for _, c := range cases {
		got := legacyResult("TLS-10-ACCEPTED", c.version, c.lo)
		if got.Status != c.want || got.Evidence != c.ev {
			t.Errorf("%s: %s %q, want %s %q (%s)", c.name, got.Status, got.Evidence, c.want, c.ev, got.Detail)
		}
		if (got.Status == check.Warn || got.Status == check.Fail) && got.Fix == "" {
			t.Errorf("%s: an accepted legacy version needs a fix", c.name)
		}
	}
	if got := legacyResult("TLS-10-ACCEPTED", rawtls.VersionTLS10, legacyOutcome{err: errSkipped}); got.Raw != "" || !strings.Contains(got.Detail, "not probed") {
		t.Errorf("a skipped probe must say so without a raw error: %+v", got)
	}
}

func TestLegacyVerdict(t *testing.T) {
	if a, r := legacyVerdict(legacyOutcome{}); a || r {
		t.Error("no outcome is neither accepted nor refused")
	}
	if a, r := legacyVerdict(legacyOutcome{out: &rawtls.LegacyOutcome{Accepted: true}}); !a || r {
		t.Error("accepted")
	}
	if a, r := legacyVerdict(legacyOutcome{out: &rawtls.LegacyOutcome{Alert: &rawtls.Alert{Desc: 70}}}); a || !r {
		t.Error("alert 70 is a refusal")
	}
}

func TestClassicalVerdict(t *testing.T) {
	cases := []struct {
		name              string
		ro                rawOutcome
		accepted, refused bool
	}{
		{"x25519 chosen", pickedOnly(rawtls.GroupX25519), true, false},
		{"P-384 asked for in a HelloRetryRequest", retryFor(rawtls.GroupSecp384r1, false), true, false},
		{"hybrid chosen is not a classical answer", pickedOnly(rawtls.GroupX25519MLKEM768), false, false},
		{"refused", alertOf(40), false, true},
		{"silent", timedOut(), false, false},
	}
	for _, c := range cases {
		a, r := classicalVerdict(c.ro)
		if a != c.accepted || r != c.refused {
			t.Errorf("%s: accepted=%v refused=%v, want %v %v", c.name, a, r, c.accepted, c.refused)
		}
	}
}

func TestRawText(t *testing.T) {
	ro := rawOutcome{out: &rawtls.Outcome{Alert: &rawtls.Alert{Desc: 40}, Violation: "bad", ShareErr: "short", FinishedErr: "mac"}}
	got := rawText(ro)
	for _, want := range []string{"alert handshake_failure(40)", "protocol violation: bad", "key share: short", "finished: mac"} {
		if !strings.Contains(got, want) {
			t.Errorf("rawText %q lacks %q", got, want)
		}
	}
	if got := rawText(rawOutcome{err: errSkipped}); got != "" {
		t.Errorf("a skipped probe has no raw text, got %q", got)
	}
}

func shareOutcome(g uint16, n int, shareErr string) rawOutcome { // a ServerHello for g with an n-byte share
	return rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, Group: g, ShareLen: n, ShareErr: shareErr}}
}

// Groups with a probe-only share (no private key) can reach Pass on the
// ServerHello alone, with the weaker evidence that goes with it.
func TestPureResultProbeOnly(t *testing.T) {
	g := rawtls.GroupMLKEM512
	cases := []struct {
		name   string
		ro     rawOutcome
		seen   bool
		only12 bool
		want   check.Status
		ev     string
	}{
		{"selected, share well formed", shareOutcome(g, 768, ""), true, false, check.Pass, check.EvidenceKeyShare},
		{"selected, share of the wrong size", shareOutcome(g, 100, "server key_exchange is 100 bytes, want 768"), true, false, check.Warn, check.EvidenceKeyShare},
		{"another group selected", shareOutcome(rawtls.GroupMLKEM768, 1088, ""), true, false, check.Unknown, ""},
		{"refused, TLS 1.3 seen elsewhere", alertOf(40), true, false, check.Info, check.EvidenceAlert},
		{"refused, nothing else completed", alertOf(40), false, false, check.Unknown, ""},
		{"timeout", timedOut(), true, false, check.Unknown, ""},
		{"TLS 1.2-only server", alertOf(70), false, true, check.Info, check.EvidenceDerived},
	}
	for _, c := range cases {
		got := pureResult("TLS-PURE-MLKEM512", g, c.ro, c.seen, c.only12)
		if got.Status != c.want || got.Evidence != c.ev {
			t.Errorf("%s: status %s evidence %q, want %s %q (%s)", c.name, got.Status, got.Evidence, c.want, c.ev, got.Detail)
		}
	}
	// A group a handshake can complete with still needs the verified Finished.
	if r := pureResult("TLS-PURE-MLKEM768", rawtls.GroupMLKEM768, shareOutcome(rawtls.GroupMLKEM768, 1088, ""), true, false); r.Status != check.Warn {
		t.Errorf("a selected MLKEM768 without a verified Finished must stay a warning, got %s", r.Status)
	}
}

func TestKyberDraftResult(t *testing.T) {
	g := rawtls.GroupX25519Kyber768Draft00
	cases := []struct {
		name   string
		ro     rawOutcome
		seen   bool
		only12 bool
		want   check.Status
		ev     string
	}{
		{"selected, share well formed", shareOutcome(g, 1120, ""), true, false, check.Info, check.EvidenceKeyShare},
		{"selected, malformed share", shareOutcome(g, 10, "server key_exchange is 10 bytes, want 1120"), true, false, check.Warn, check.EvidenceKeyShare},
		{"another group selected", shareOutcome(rawtls.GroupX25519, 32, ""), true, false, check.Unknown, ""},
		{"refused, TLS 1.3 seen elsewhere", alertOf(40), true, false, check.Info, check.EvidenceAlert},
		{"refused, nothing else completed", alertOf(40), false, false, check.Unknown, ""},
		{"timeout", timedOut(), true, false, check.Unknown, ""},
		{"TLS 1.2-only server", alertOf(70), false, true, check.Info, check.EvidenceDerived},
	}
	for _, c := range cases {
		got := kyberDraftResult(c.ro, c.seen, c.only12)
		if got.ID != "TLS-KEX-KYBER-DRAFT" || got.Status != c.want || got.Evidence != c.ev {
			t.Errorf("%s: %s status %s evidence %q, want %s %q (%s)", c.name, got.ID, got.Status, got.Evidence, c.want, c.ev, got.Detail)
		}
	}
	if r := kyberDraftResult(shareOutcome(g, 1120, ""), true, false); r.Fix == "" {
		t.Error("an accepted obsolete group needs a fix hint")
	}
}

func TestSSL3ResultNamesTheMissingSNI(t *testing.T) {
	got := legacyResult("TLS-SSL3-ACCEPTED", rawtls.VersionSSL30, legacyOutcome{out: &rawtls.LegacyOutcome{Accepted: true, ServerVersion: rawtls.VersionSSL30}})
	if got.Status != check.Fail || !strings.Contains(got.Detail, "no server name") {
		t.Fatalf("%+v", got)
	}
	if got := legacyResult("TLS-10-ACCEPTED", rawtls.VersionTLS10, legacyOutcome{out: &rawtls.LegacyOutcome{Accepted: true, ServerVersion: rawtls.VersionTLS10}}); strings.Contains(got.Detail, "server name") {
		t.Fatalf("TLS 1.0 hellos carry SNI: %+v", got)
	}
}
