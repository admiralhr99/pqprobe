package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

func TestProbe3DES(t *testing.T) {
	legacy := startServer(t, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	if res := probe(t, legacy).Find("TLS-3DES"); res == nil || res.Status != check.Warn || !strings.Contains(res.Detail, "3DES") {
		t.Fatalf("3DES server: %+v", res)
	}
	modern := startServer(t, &tls.Config{})
	if res := probe(t, modern).Find("TLS-3DES"); res == nil || res.Status != check.Pass {
		t.Fatalf("modern server: %+v", res)
	}
}

// A TLS 1.2 server that asks for a client certificate and then aborts has
// still accepted TLS 1.2: the version is known when the request arrives.
func TestTLS12AcceptedBeforeClientCertCheck(t *testing.T) {
	port := startServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert})
	o := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}}
	oc := handshake(context.Background(), o, nil, tls.VersionTLS12, tls.VersionTLS12)
	if !oc.acceptedBeforeCertCheck() {
		t.Fatalf("want accepted-before-cert-check: %+v", oc)
	}
	r := probe(t, port)
	if res := r.Find("TLS-12-ACCEPTED"); res == nil || res.Evidence != check.EvidenceServerHello || !strings.Contains(res.Detail, "client certificate") {
		t.Fatalf("TLS-12-ACCEPTED: %+v", res)
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		if !(outcome{certReq: true, certReqVersion: v}).acceptedBeforeCertCheck() {
			t.Errorf("version 0x%04x should count as accepted before cert check", v)
		}
	}
	if (outcome{certReq: true, certReqVersion: tls.VersionTLS13}).acceptedBeforeCertCheck() {
		t.Error("TLS 1.3 cert request must not count as pre-TLS-1.3 acceptedBeforeCertCheck")
	}
}

func TestEKCheckResult(t *testing.T) {
	g := rawtls.GroupX25519MLKEM768
	alert := func(d byte) rawOutcome {
		return rawOutcome{out: &rawtls.Outcome{Alert: &rawtls.Alert{Level: 2, Desc: d}}}
	}
	if r := ekCheckResult(g, alert(47)); r.Status != check.Pass || !strings.Contains(r.Detail, "illegal_parameter") {
		t.Fatalf("illegal_parameter: %+v", r)
	}
	if r := ekCheckResult(g, alert(40)); r.Status != check.Pass || !strings.Contains(r.Detail, "rather than") {
		t.Fatalf("other alert: %+v", r)
	}
	acc := rawOutcome{out: &rawtls.Outcome{Version: 0x0304, Group: g, ShareLen: 1120}}
	if r := ekCheckResult(g, acc); r.Status != check.Fail || r.Fix == "" {
		t.Fatalf("accepted: %+v", r)
	}
	if r := ekCheckResult(g, rawOutcome{}); r.Status != check.Unknown {
		t.Fatalf("no answer: %+v", r)
	}
	// A real Go server refuses, end to end through the thorough profile.
	port := startServer(t, &tls.Config{})
	rep := Probe(context.Background(), Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}, Profile: ProfileThorough})
	if res := rep.Find("TLS-MLKEM-EKCHECK"); res == nil || res.Status != check.Pass {
		t.Fatalf("thorough probe of a Go server: %+v", res)
	}
}

// A mutual-TLS server that only speaks TLS 1.0 or 1.1 and accepts 3DES
// selects it before asking for a client certificate: that is acceptance,
// not a refusal.
func TestProbe3DESOnTLS11WithClientCert(t *testing.T) {
	port := startServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}, ClientAuth: tls.RequireAnyClientCert})
	o := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}}
	oc := handshakeSuites(context.Background(), o, nil, tls.VersionTLS10, tls.VersionTLS12, des3Suites)
	if oc.state != nil || !oc.certReq || oc.certReqVersion != tls.VersionTLS11 {
		t.Fatalf("want a TLS 1.1 certificate request and an abort: %+v", oc)
	}
	if res := des3Result(oc); res.Status != check.Warn || res.Evidence != check.EvidenceServerHello {
		t.Fatalf("TLS-3DES: %+v", res)
	}
}
