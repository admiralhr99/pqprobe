package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
	"github.com/admiralhr99/pqprobe/internal/score"
)

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

// leafChain builds a one-certificate chain with the given validity.
func leafChain(issued time.Time, days int, tier certinfo.Tier) *certinfo.Chain {
	return &certinfo.Chain{
		Certs:   []certinfo.Cert{{KeyAlg: "ECDSA-P-384", Tier: tier, NotBefore: issued, NotAfter: issued.AddDate(0, 0, days)}},
		Weakest: tier,
	}
}

func TestChainResultTiers(t *testing.T) {
	cases := []struct {
		name string
		tier certinfo.Tier
		want check.Status
		fix  bool
	}{
		{"post-quantum", certinfo.TierPostQuantum, check.Pass, false},
		{"interim P-384", certinfo.TierInterim, check.Info, false},
		{"rsa-2048", certinfo.TierRSA2048, check.Info, true},
		{"non-cnsa ECC", certinfo.TierClassicalEC, check.Info, true},
		{"weak", certinfo.TierWeak, check.Fail, true},
		{"unknown algorithm", certinfo.TierUnknown, check.Unknown, false},
	}
	for _, c := range cases {
		ch := leafChain(day("2026-06-01"), 90, c.tier)
		ch.Certs[0].WeakReason = "RSA-1024 key"
		got := chainResult(ch)
		if got.ID != "TLS-CERT-CHAIN" || got.Status != c.want || (got.Fix != "") != c.fix {
			t.Errorf("%s: %s fix=%v, want %s fix=%v (%s)", c.name, got.Status, got.Fix != "", c.want, c.fix, got.Detail)
		}
	}
	weak := chainResult(leafChain(day("2026-06-01"), 90, certinfo.TierWeak))
	if !strings.Contains(weak.Detail, "weakest non-root link") {
		t.Errorf("detail should name the weakest link: %q", weak.Detail)
	}
}

func TestChainResultTrustText(t *testing.T) {
	ch := leafChain(day("2026-06-01"), 90, certinfo.TierInterim)
	if got := chainResult(ch); strings.Contains(got.Detail, "system roots") {
		t.Errorf("an unchecked chain must not claim a verdict: %q", got.Detail)
	}
	ch.TrustChecked, ch.Trusted = true, true
	if got := chainResult(ch); !strings.Contains(got.Detail, "verifies against this machine's system roots") {
		t.Errorf("trusted chain: %q", got.Detail)
	}
	ch.Trusted, ch.TrustErr = false, "x509: certificate signed by unknown authority"
	if got := chainResult(ch); !strings.Contains(got.Detail, "does NOT verify") || !strings.Contains(got.Detail, "unknown authority") {
		t.Errorf("untrusted chain: %q", got.Detail)
	}
	ch.Trusted, ch.TrustErr, ch.CustomRoots = true, "", true
	if got := chainResult(ch); !strings.Contains(got.Detail, "plus the --ca-cert bundle") {
		t.Errorf("custom roots: %q", got.Detail)
	}
	ch.HostnameChecked, ch.Hostname, ch.HostnameErr = true, "wrong.test", "x509: certificate is valid for leaf.test, not wrong.test"
	got := chainResult(ch)
	if !strings.Contains(got.Detail, "does NOT cover wrong.test") || got.Status != check.Info || got.Fix != "" {
		t.Errorf("hostname mismatch is reported in the detail only (a fix would turn it into a cnsa warning): %+v", got)
	}
	ch.HostnameErr = ""
	if got := chainResult(ch); !strings.Contains(got.Detail, "the leaf covers wrong.test") {
		t.Errorf("hostname match: %q", got.Detail)
	}
}

func TestLifetimeResult(t *testing.T) {
	cases := []struct {
		name    string
		issued  string
		days    int
		trusted bool
		expired bool
		want    check.Status
		sub     string
		fix     bool
	}{
		{"47 days", "2026-06-01", 47, true, false, check.Pass, "47-day limit", false},
		{"90 days", "2026-06-01", 90, true, false, check.Pass, "100-day limit", false},
		{"150 days", "2026-06-01", 150, true, false, check.Info, "100-day limit that starts 2027-03-15", true},
		{"200 days", "2026-06-01", 200, true, false, check.Info, "over the 100-day limit", true},
		{"398 days, issued under the old limit", "2025-06-01", 398, true, false, check.Info, "allowed when it was issued", true},
		{"398 days, issued under the 200-day limit", "2026-06-01", 398, true, false, check.Warn, "exceeds the 200-day maximum", true},
		{"398 days, trust not checked", "2026-06-01", 398, false, false, check.Info, "trust could not be checked", true},
		{"400 days issued in 2025", "2025-06-01", 400, true, false, check.Warn, "exceeds the 398-day maximum", true},
		{"expired", "2025-01-01", 90, true, true, check.Fail, "outside its validity period", true},
	}
	for _, c := range cases {
		ch := leafChain(day(c.issued), c.days, certinfo.TierInterim)
		ch.TrustChecked, ch.Trusted, ch.SystemTrusted = c.trusted, c.trusted, c.trusted
		ch.Expired, ch.ExpiredWhat = c.expired, "leaf expired"
		got := lifetimeResult(ch)
		if got.ID != "TLS-CERT-LIFETIME" || got.Status != c.want || !strings.Contains(got.Detail, c.sub) || (got.Fix != "") != c.fix {
			t.Errorf("%s: %s fix=%v %q, want %s containing %q fix=%v", c.name, got.Status, got.Fix != "", got.Detail, c.want, c.sub, c.fix)
		}
	}
	// Trusted only through --ca-cert: a private CA, not held to the public limit.
	ch := leafChain(day("2026-06-01"), 398, certinfo.TierInterim)
	ch.TrustChecked, ch.Trusted, ch.CustomRoots = true, true, true
	if got := lifetimeResult(ch); got.Status != check.Info || !strings.Contains(got.Detail, "only through the --ca-cert bundle") {
		t.Errorf("private CA via --ca-cert: %+v", got)
	}
}

func TestChainResultsEmpty(t *testing.T) {
	if got := chainResults(nil); got != nil {
		t.Errorf("nil chain: %+v", got)
	}
	if got := chainResults(&certinfo.Chain{}); got != nil {
		t.Errorf("empty chain: %+v", got)
	}
	got := chainResults(leafChain(day("2026-06-01"), 90, certinfo.TierInterim))
	if len(got) != 2 || got[0].ID != "TLS-CERT-CHAIN" || got[1].ID != "TLS-CERT-LIFETIME" {
		t.Errorf("want chain and lifetime results, got %+v", got)
	}
}

func TestLegacyState(t *testing.T) {
	refused := legacyOutcome{out: &rawtls.LegacyOutcome{Alert: &rawtls.Alert{Desc: 70}}}
	accepted := legacyOutcome{out: &rawtls.LegacyOutcome{Accepted: true}}
	silent := legacyOutcome{err: context.DeadlineExceeded}
	cases := []struct {
		name     string
		v10, v11 *legacyOutcome
		want     score.Legacy
	}{
		{"both refused", &refused, &refused, score.LegacyDisabled},
		{"TLS 1.0 accepted", &accepted, &refused, score.LegacyEnabled},
		{"TLS 1.1 accepted", &refused, &accepted, score.LegacyEnabled},
		{"one refused, one silent", &refused, &silent, score.LegacyInconclusive},
		{"both silent", &silent, &silent, score.LegacyInconclusive},
		{"not run", nil, nil, score.LegacyInconclusive},
		{"one refused, one not run", &refused, nil, score.LegacyInconclusive},
	}
	for _, c := range cases {
		r := newRunner(context.Background(), Options{})
		if c.v10 != nil {
			r.old["v10"] = *c.v10
		}
		if c.v11 != nil {
			r.old["v11"] = *c.v11
		}
		if got := legacyState(r); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestChainDERPrefersLibraryStateThenRawHandshakes(t *testing.T) {
	r := newRunner(context.Background(), Options{})
	raw := [][]byte{{1, 2, 3}, {4, 5}}
	r.raw[rawMLDSA] = rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, KeyExchangeOK: true, Chain: raw}}
	if got := chainDER(nil, r); len(got) != 2 || got[0][0] != 1 {
		t.Errorf("raw chain not used: %v", got)
	}
	// A handshake that did not verify must not supply a chain.
	r.raw[rawMLDSA] = rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, Chain: raw}}
	if got := chainDER(nil, r); got != nil {
		t.Errorf("unverified handshake supplied a chain: %v", got)
	}
	st := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte{9}}}}
	r.raw[rawMLDSA] = rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, KeyExchangeOK: true, Chain: raw}}
	if got := chainDER(st, r); len(got) != 1 || got[0][0] != 9 {
		t.Errorf("library state must win: %v", got)
	}
}

func TestScoreFactsPicksTheNegotiatedGroup(t *testing.T) {
	r := newRunner(context.Background(), Options{})
	hybrid := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}}
	classic := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}}
	none := outcome{err: errSkipped}

	if f, ok := scoreFacts(r, hybrid, classic, none, 0, true, nil); !ok || f.KexGroup != uint16(tls.X25519MLKEM768) || !f.TLS13 {
		t.Errorf("default client's group should be rated: %+v ok=%v", f, ok)
	}
	if f, _ := scoreFacts(r, none, classic, none, uint16(tls.SecP384r1MLKEM1024), true, nil); f.KexGroup != uint16(tls.SecP384r1MLKEM1024) {
		t.Errorf("a probed PQ group beats the classical control: %+v", f)
	}
	if f, _ := scoreFacts(r, none, classic, none, 0, true, nil); f.KexGroup != uint16(tls.X25519) {
		t.Errorf("fall back to the control's group: %+v", f)
	}
	t12 := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP256, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	f, ok := scoreFacts(r, none, none, t12, 0, false, nil)
	if !ok || !f.TLS12ECDHE || f.TLS13 || f.KexGroup != uint16(tls.CurveP256) {
		t.Errorf("TLS 1.2 ECDHE server: %+v ok=%v", f, ok)
	}
	if _, ok := scoreFacts(r, none, none, none, 0, false, nil); ok {
		t.Error("nothing completed: there is nothing to rate")
	}
}

func TestCertCompResult(t *testing.T) {
	compressed := rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, KeyExchangeOK: true, CertCompression: rawtls.CertCompBrotli}}
	if res := certCompResult(compressed, true, false); res.Status != check.Pass || !strings.Contains(res.Detail, "brotli") {
		t.Fatalf("compressed: %+v", res)
	}
	plain := rawOutcome{out: &rawtls.Outcome{Version: wireTLS13, KeyExchangeOK: true}}
	if res := certCompResult(plain, true, false); res.Status != check.Info || res.Fix == "" {
		t.Fatalf("uncompressed: %+v", res)
	}
	if res := certCompResult(rawOutcome{}, false, true); res.Status != check.Info {
		t.Fatalf("tls12-only: %+v", res)
	}
}
