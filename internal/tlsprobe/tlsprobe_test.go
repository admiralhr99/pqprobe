package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func startServer(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func probe(t *testing.T, port int) *check.Report {
	t.Helper()
	return Probe(context.Background(), Options{
		Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{},
	})
}

func status(t *testing.T, r *check.Report, id string) check.Status {
	t.Helper()
	res := r.Find(id)
	if res == nil {
		t.Fatalf("result %s missing; have %+v", id, r.Results)
	}
	return res.Status
}

func TestProbeHybridServer(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{}))
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture = %s, want pq; results %+v", r.Posture, r.Results)
	}
	if s := status(t, r, "TLS-KEX-X25519MLKEM768"); s != check.Pass {
		t.Fatalf("X25519MLKEM768 = %s", s)
	}
	if s := status(t, r, "TLS-KEX-NEGOTIATED"); s != check.Pass {
		t.Fatalf("negotiated = %s", s)
	}
}

func TestProbeClassicalOnlyServer(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}))
	if r.Posture != check.PostureClassical {
		t.Fatalf("posture = %s, want classical", r.Posture)
	}
	res := r.Find("TLS-KEX-X25519MLKEM768")
	if res.Status != check.Fail || res.Raw == "" || res.Fix == "" {
		t.Fatalf("want fail with raw alert and fix, got %+v", res)
	}
	// optional groups are informational, never a failure
	if s := status(t, r, "TLS-KEX-SECP384R1MLKEM1024"); s != check.Info {
		t.Fatalf("optional group = %s, want info", s)
	}
}

func TestNegotiatedWarnsWhenServerPrefersClassical(t *testing.T) {
	classic := outcome{state: &tls.ConnectionState{CurveID: tls.X25519}}
	hybrid := outcome{state: &tls.ConnectionState{CurveID: tls.X25519MLKEM768}}

	x := []string{"X25519MLKEM768"}
	res, h := negotiated(classic, x)
	if res.Status != check.Warn || h || !strings.Contains(res.Detail, "prefers classical") {
		t.Fatalf("classical pick with hybrid support: %+v hybrid=%v", res, h)
	}
	if res, _ := negotiated(classic, nil); res.Status != check.Info {
		t.Fatalf("classical pick without hybrid support = %s, want info", res.Status)
	}
	if res, h := negotiated(hybrid, x); res.Status != check.Pass || !h {
		t.Fatalf("hybrid pick: %+v", res)
	}
	if res, _ := negotiated(outcome{err: fmt.Errorf("boom")}, x); res.Status != check.Unknown || res.Raw != "boom" {
		t.Fatalf("failed handshake: %+v", res)
	}
}

// The group list Microsoft's 2026-10-05 RDP post shows on Windows Server 2025:
// the NIST-curve hybrids and classical groups, no X25519MLKEM768.
func TestProbeNISTHybridsOnlyServer(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{CurvePreferences: []tls.CurveID{
		tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP384, tls.CurveP256,
	}}))
	if r.Posture != check.PosturePartial {
		t.Fatalf("posture = %s, want partial: a default client gets X25519", r.Posture)
	}
	x := r.Find("TLS-KEX-X25519MLKEM768")
	if x == nil || x.Status != check.Fail || !strings.Contains(x.Fix, "Enable X25519MLKEM768 next to SecP256r1MLKEM768, SecP384r1MLKEM1024") {
		t.Fatalf("TLS-KEX-X25519MLKEM768 = %+v", x)
	}
	if s := status(t, r, "TLS-KEX-SECP384R1MLKEM1024"); s != check.Pass {
		t.Fatalf("SecP384r1MLKEM1024 = %s", s)
	}
	neg := r.Find("TLS-KEX-NEGOTIATED")
	if neg == nil || neg.Status != check.Warn || !strings.Contains(neg.Detail, "but not X25519MLKEM768") {
		t.Fatalf("TLS-KEX-NEGOTIATED = %+v", neg)
	}
}

// A Schannel server with SecP384r1MLKEM1024 and SecP256r1MLKEM768 enabled but
// not X25519MLKEM768 does not prefer classical: it lacks the client's hybrid.
func TestNegotiatedNISTHybridsOnly(t *testing.T) {
	classic := outcome{state: &tls.ConnectionState{CurveID: tls.X25519}}
	res, _ := negotiated(classic, []string{"SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
	if res.Status != check.Warn || strings.Contains(res.Detail, "prefers classical") ||
		!strings.Contains(res.Detail, "but not X25519MLKEM768") || !strings.Contains(res.Detail, "SecP384r1MLKEM1024") {
		t.Fatalf("%+v", res)
	}
}

func TestDecidePosture(t *testing.T) {
	cases := []struct {
		name                                                            string
		anyPass, negHybrid, negFailed, tls12Only, tls13Seen, anyUnknown bool
		want                                                            check.Posture
	}{
		{"hybrid accepted and negotiated", true, true, false, false, true, false, check.PosturePQ},
		{"hybrid accepted, default handshake failed", true, false, true, false, true, false, check.PosturePQ},
		{"hybrid accepted but classical preferred", true, false, false, false, true, false, check.PosturePartial},
		{"tls1.2 only", false, false, true, true, false, false, check.PostureClassical},
		{"tls1.3 seen, every group answered no", false, false, false, false, true, false, check.PostureClassical},
		{"tls1.3 seen but a group was inconclusive", false, false, false, false, true, true, check.PostureUnknown},
		{"nothing reachable", false, false, true, false, false, true, check.PostureUnknown},
	}
	for _, c := range cases {
		got := decidePosture(c.anyPass, c.negHybrid, c.negFailed, c.tls12Only, c.tls13Seen, c.anyUnknown)
		if got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestProbeTLS12Only(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{MaxVersion: tls.VersionTLS12}))
	if r.Posture != check.PostureClassical {
		t.Fatalf("posture = %s, want classical", r.Posture)
	}
	if s := status(t, r, "TLS-13"); s != check.Fail {
		t.Fatalf("TLS-13 = %s, want fail", s)
	}
	if r.Find("TLS-CERT") == nil || r.Find("TLS-CHAIN-P256-CA") == nil {
		t.Fatalf("TLS 1.2-only server should still report TLS-CERT and TLS-CHAIN-P256-CA: %+v", r.Results)
	}
}

// A server whose highest version is TLS 1.0 answers newer hellos with a TLS
// 1.0 ServerHello: that shows it has no TLS 1.3, so it is classical, not
// unknown (found against tls-v1-0.badssl.com:1010).
func TestProbeTLS10OnlyIsClassical(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}))
	if r.Posture != check.PostureClassical || r.Mode != check.ModeClassicalOnly {
		t.Fatalf("posture %s mode %s: %+v", r.Posture, r.Mode, r.Results)
	}
	if res := r.Find("TLS-13"); res.Status != check.Fail || !strings.Contains(res.Detail, "highest version is TLS 1.0") {
		t.Fatalf("%+v", res)
	}
	if s := status(t, r, "TLS-KEX-X25519MLKEM768"); s != check.Fail {
		t.Fatalf("X25519MLKEM768 = %s", s)
	}
	if res := r.Find("TLS-12-RSA-KEX"); res.Status != check.Info || !strings.Contains(res.Detail, "TLS 1.0") {
		t.Fatalf("%+v", res)
	}
}

func TestSelectedOldVersion(t *testing.T) {
	for in, want := range map[string]uint16{
		"tls: server selected unsupported protocol version 301":  tls.VersionTLS10,
		"tls: server selected unsupported protocol version 302":  tls.VersionTLS11,
		"tls: server selected unsupported protocol version 300":  0x0300,
		"tls: server selected unsupported protocol version 303":  0,
		"tls: server selected unsupported protocol version 7f1c": 0,
		"remote error: tls: handshake failure":                   0,
	} {
		got, _ := selectedOldVersion(errors.New(in))
		if got != want {
			t.Errorf("%q: %x want %x", in, got, want)
		}
	}
}

func TestProbeUnreachableIsUnknownNotClassical(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens any more
	r := probe(t, port)
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture = %s, want unknown", r.Posture)
	}
	for _, res := range r.Results {
		if res.Status == check.Fail || res.Status == check.Pass {
			t.Fatalf("unreachable target produced %s for %s", res.Status, res.ID)
		}
	}
}

func TestProbeNonTLSServerIsUnknown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Write([]byte("SSH-2.0-test\r\n")); time.Sleep(200 * time.Millisecond); c.Close() }()
		}
	}()
	r := probe(t, l.Addr().(*net.TCPAddr).Port)
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture = %s, want unknown", r.Posture)
	}
}

func TestRejected(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{fmt.Errorf("remote error: tls: handshake failure"), true},
		{fmt.Errorf("remote error: tls: illegal parameter"), true},
		{fmt.Errorf("remote error: tls: insufficient security"), true},
		{fmt.Errorf("wrapped: %w", fmt.Errorf("remote error: tls: handshake failure")), true},
		{fmt.Errorf("i/o timeout"), false},
		{fmt.Errorf("connection reset by peer"), false},
		{fmt.Errorf("remote error: tls: protocol version not supported"), false},
	}
	for _, c := range cases {
		if got := rejected(c.err); got != c.want {
			t.Errorf("%v: got %v want %v", c.err, got, c.want)
		}
	}
}

func TestApplyControlFailure(t *testing.T) {
	r := check.New("tls", "x:443")
	r.Posture = check.PostureClassical
	r.Add(check.Result{ID: "TLS-KEX-X25519MLKEM768", Status: check.Fail, Detail: "server rejected"})
	r.Add(check.Result{ID: "TLS-12-RSA-KEX", Status: check.Pass, Evidence: check.EvidenceAlert, Detail: "refused"})
	r.Add(check.Result{ID: "TLS-13", Status: check.Pass})
	ApplyControlFailure(r, fmt.Errorf("boom"))
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture = %s", r.Posture)
	}
	if r.Find("TLS-KEX-X25519MLKEM768").Status != check.Unknown {
		t.Fatal("fail should be downgraded to unknown")
	}
	if r.Find("TLS-12-RSA-KEX").Status != check.Unknown {
		t.Fatal("alert-based TLS-12-RSA-KEX pass should be downgraded to unknown")
	}
	if r.Find("TLS-13").Status != check.Pass {
		t.Fatal("non-KEX results must be untouched")
	}
	if len(r.Notes) == 0 {
		t.Fatal("expected a note")
	}
}

// A server that demands a client certificate: in TLS 1.3 the client has
// verified the server's Finished before the server rejects it, so the hybrid
// result stands and the report carries the mutual-TLS note.
func TestProbeMutualTLSServer(t *testing.T) {
	port := startServer(t, &tls.Config{ClientAuth: tls.RequireAnyClientCert})
	r := probe(t, port)
	if s := status(t, r, "TLS-KEX-X25519MLKEM768"); s != check.Pass {
		t.Fatalf("X25519MLKEM768 = %s; results %+v", s, r.Results)
	}
	found := false
	for _, n := range r.Notes {
		found = found || strings.Contains(n, "client certificate (mutual TLS)")
	}
	if !found {
		t.Fatalf("mutual-TLS note missing: %q", r.Notes)
	}

	o := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}}
	if oc := handshake(context.Background(), o, nil, tls.VersionTLS12, tls.VersionTLS12); !oc.certReq || oc.err == nil {
		t.Fatalf("TLS 1.2 with a required certificate must fail and record the request: %+v", oc)
	}
	plain := Options{Host: "127.0.0.1", Port: startServer(t, &tls.Config{}), Timeout: 3 * time.Second, Dialer: &net.Dialer{}}
	if oc := handshake(context.Background(), plain, nil, tls.VersionTLS13, tls.VersionTLS13); oc.certReq || oc.err != nil {
		t.Fatalf("no CertificateRequest from a plain server: %+v", oc)
	}
}

func TestCertInfoCertsNamesUnknownX509Algorithms(t *testing.T) {
	for _, tc := range []struct {
		file    string
		wantKey string
		wantSig string
		wantPQ  bool
	}{
		{"../certinfo/testdata/ml-dsa-65.der", "ML-DSA-65", "ML-DSA-65", true},
		{"../certinfo/testdata/ed448.der", "Ed448", "Ed448", false},
	} {
		der, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		certs := parseServed([][]byte{der})
		if len(certs) != 1 {
			t.Fatalf("%s: parseServed returned %d certs", tc.file, len(certs))
		}
		res := certInfoCerts(certs)
		if !strings.Contains(res.Detail, LeafKeyPrefix+tc.wantKey+", signature "+tc.wantSig) {
			t.Errorf("%s: TLS-CERT detail = %q, want %q", tc.file, res.Detail, LeafKeyPrefix+tc.wantKey+", signature "+tc.wantSig)
		}
		if tc.wantPQ && strings.Contains(res.Detail, "not deployed in browsers") {
			t.Errorf("%s: PQ leaf should not carry the classical browser-deployment note: %q", tc.file, res.Detail)
		}
	}
}
