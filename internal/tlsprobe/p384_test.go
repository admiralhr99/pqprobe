package tlsprobe

import (
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// errAlert is the error crypto/tls returns for an alert from the server.
func errAlert(desc string) error { return errors.New("remote error: tls: " + desc) }

func TestP384Result(t *testing.T) {
	x, p384 := rawtls.GroupX25519, rawtls.GroupSecp384r1
	xn, pn := rawtls.GroupName(x), rawtls.GroupName(p384)
	t12ok := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP384}}
	refused12 := outcome{err: errAlert("handshake failure")}
	for _, c := range []struct {
		name               string
		one, chrome, first rawOutcome
		t12                outcome
		tls12Only          bool
		status             check.Status
		detail, fix        []string
	}{
		{"accepted and kept", completedOn(p384), pickedOnly(x), pickedOnly(p384), t12ok, false, check.Pass,
			[]string{"accepted in TLS 1.3", "and in TLS 1.2", "(Chrome) gets " + xn, "Go 1.27.5) gets " + pn}, nil},
		{"accepted, but a P-384-first client is moved", completedOn(p384), pickedOnly(x), retryFor(x, false), t12ok, false, check.Info,
			[]string{"gets " + xn + " (after a HelloRetryRequest)"}, []string{"moves a client that prefers secp384r1 to " + xn}},
		{"refused", alertOf(40), pickedOnly(x), retryFor(x, false), refused12, false, check.Info,
			[]string{pn + " refused in TLS 1.3"}, []string{"Enable secp384r1"}},
		{"tls 1.2 server with P-384", alertOf(70), rawOutcome{}, rawOutcome{}, t12ok, true, check.Pass,
			[]string{"accepted in TLS 1.2"}, nil},
		{"tls 1.2 server without P-384", alertOf(70), rawOutcome{}, rawOutcome{}, refused12, true, check.Info,
			[]string{"was refused"}, []string{"Enable secp384r1"}},
		{"timeout", timedOut(), timedOut(), timedOut(), outcome{err: os.ErrDeadlineExceeded}, false, check.Unknown, []string{"inconclusive"}, nil},
	} {
		res := p384Result(c.one, c.chrome, c.first, c.t12, true, true, c.tls12Only)
		if res.ID != "TLS-P384" || res.Status != c.status {
			t.Errorf("%s: %s %q", c.name, res.Status, res.Detail)
			continue
		}
		for _, w := range c.detail {
			if !strings.Contains(res.Detail, w) {
				t.Errorf("%s: detail %q lacks %q", c.name, res.Detail, w)
			}
		}
		for _, w := range c.fix {
			if !strings.Contains(res.Fix, w) {
				t.Errorf("%s: fix %q lacks %q", c.name, res.Fix, w)
			}
		}
		if c.fix == nil && res.Fix != "" {
			t.Errorf("%s: unexpected fix %q", c.name, res.Fix)
		}
	}
}

func cnsaChain(algs ...string) *certinfo.Chain {
	ch := &certinfo.Chain{}
	for i, a := range algs {
		c := certinfo.Cert{Subject: "CN=c" + string(rune('0'+i)), KeyAlg: a, IsCA: i > 0}
		switch {
		case strings.HasPrefix(a, "ML-DSA"):
			c.Tier = certinfo.TierPostQuantum
		case a == "ECDSA-P-384" || a == "ECDSA-P-521" || a == "RSA-3072" || a == "RSA-4096":
			c.Tier = certinfo.TierInterim
		default:
			c.Tier = certinfo.TierClassicalEC
		}
		ch.Certs = append(ch.Certs, c)
	}
	return ch
}

func TestCNSA2Result(t *testing.T) {
	hy := outcome{state: &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.SecP384r1MLKEM1024}}
	hyNo := outcome{err: errAlert("handshake failure")}
	hyTimeout := outcome{err: os.ErrDeadlineExceeded}
	pureOK := completedOn(rawtls.GroupMLKEM1024)
	for _, c := range []struct {
		name      string
		hy        outcome
		pure      rawOutcome
		tls12Only bool
		chain     *certinfo.Chain
		status    check.Status
		want      string
	}{
		{"hybrid and P-384 chain", hy, alertOf(40), false, cnsaChain("ECDSA-P-384", "ECDSA-P-384"), check.Pass, "CNSA 1.0 keys"},
		{"pure 1024 and ML-DSA-87 chain", hyNo, pureOK, false, cnsaChain("ML-DSA-87", "ML-DSA-87"), check.Pass, "MLKEM1024 and an ML-DSA-87 chain"},
		{"served root ignored", hy, alertOf(40), false, cnsaChain("RSA-3072", "RSA-4096", "ECDSA-P-256"), check.Fail, "CN=c2"},
		{"P-256 leaf", hy, alertOf(40), false, cnsaChain("ECDSA-P-256", "ECDSA-P-384"), check.Fail, "CN=c0 (ECDSA-P-256)"},
		{"ML-DSA-65 is not CNSA 2.0", hy, alertOf(40), false, cnsaChain("ML-DSA-65", "ECDSA-P-384"), check.Fail, "ML-DSA-65"},
		{"no 1024 group", hyNo, alertOf(40), false, cnsaChain("ECDSA-P-384"), check.Fail, "neither SecP384r1MLKEM1024 nor MLKEM1024"},
		{"tls 1.2 only", hyNo, alertOf(70), true, cnsaChain("ECDSA-P-384"), check.Fail, "no TLS 1.3"},
		{"timeout", hyTimeout, timedOut(), false, cnsaChain("ECDSA-P-384"), check.Unknown, "no clear answer"},
		{"no chain", hy, alertOf(40), false, nil, check.Unknown, "certificate chain"},
	} {
		res := cnsa2Result(c.hy, true, c.pure, true, !c.tls12Only, c.tls12Only, c.chain)
		if res.ID != "TLS-REQUIRE" || res.Status != c.status || !strings.Contains(res.Detail, c.want) {
			t.Errorf("%s: %s %q", c.name, res.Status, res.Detail)
		}
		if (res.Status == check.Fail) != (res.Fix != "") {
			t.Errorf("%s: fix %q with status %s", c.name, res.Fix, res.Status)
		}
	}
	// The served root (self-signed CA) is skipped, as the chain tier does.
	ch := cnsaChain("ECDSA-P-384", "ECDSA-P-384", "ECDSA-P-256")
	ch.Certs[2].SelfSigned = true
	if res := cnsa2Result(hy, true, alertOf(40), true, true, false, ch); res.Status != check.Pass {
		t.Errorf("served root counted: %s %q", res.Status, res.Detail)
	}
	if r, err := ParseRequire(" CNSA2 "); err != nil || r != RequireCNSA2 {
		t.Errorf("ParseRequire: %q %v", r, err)
	}
	if res := requireResult(RequireCNSA2, check.ModeClassicalOnly); res.Status != check.Fail || res.Fix != cnsa2Fix {
		t.Errorf("no TLS at all: %+v", res)
	}
}
