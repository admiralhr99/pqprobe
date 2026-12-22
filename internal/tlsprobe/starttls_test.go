package tlsprobe

import (
	"bufio"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// fakeServer speaks the plaintext dialogue of a protocol, upgrades, and serves
// TLS: the shape of a mail or database server as the probes see it.
type fakeServer struct {
	port    int
	conns   atomic.Int32 // connections accepted
	badOpen atomic.Int32 // connections that did not start with the expected dialogue
}

func startFake(t *testing.T, handle func(f *fakeServer, c net.Conn)) *fakeServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{port: l.Addr().(*net.TCPAddr).Port}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		l.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.conns.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(f, c)
			}()
		}
	}()
	return f
}

func serveTLS(c net.Conn, cfg *tls.Config) {
	tc := tls.Server(c, cfg)
	if tc.Handshake() == nil {
		_, _ = io.Copy(io.Discard, tc)
	}
}

// smtpHandler modes: "ok", "nostarttls" (EHLO without the capability),
// "greet554" (refuses at the greeting) and "refuse454" (advertises STARTTLS and
// then refuses it for a temporary reason).
func smtpHandler(mode string, cfg *tls.Config) func(*fakeServer, net.Conn) {
	return func(f *fakeServer, c net.Conn) {
		br := bufio.NewReader(c)
		sink := func() { _, _ = io.Copy(io.Discard, br) }
		if mode == "greet554" {
			_, _ = io.WriteString(c, "554 5.3.2 no SMTP service here\r\n")
			sink()
			return
		}
		_, _ = io.WriteString(c, "220 mx.example ESMTP\r\n")
		if l, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(l, "EHLO ") {
			f.badOpen.Add(1)
			return
		}
		if mode == "nostarttls" {
			_, _ = io.WriteString(c, "250-mx.example\r\n250 8BITMIME\r\n")
			sink()
			return
		}
		_, _ = io.WriteString(c, "250-mx.example\r\n250 STARTTLS\r\n")
		if l, err := br.ReadString('\n'); err != nil || strings.TrimSpace(l) != "STARTTLS" {
			f.badOpen.Add(1)
			return
		}
		if mode == "refuse454" {
			_, _ = io.WriteString(c, "454 4.7.0 TLS not available due to temporary reason\r\n")
			sink()
			return
		}
		_, _ = io.WriteString(c, "220 2.0.0 go ahead\r\n")
		serveTLS(c, cfg)
	}
}

// pgHandler modes: "ok" answers S, "N" answers N.
func pgHandler(mode string, cfg *tls.Config) func(*fakeServer, net.Conn) {
	return func(f *fakeServer, c net.Conn) {
		var req [8]byte
		if _, err := io.ReadFull(c, req[:]); err != nil || binary.BigEndian.Uint32(req[:4]) != 8 || binary.BigEndian.Uint32(req[4:]) != 80877103 {
			f.badOpen.Add(1)
			return
		}
		if mode == "N" {
			_, _ = c.Write([]byte("N"))
			_, _ = io.Copy(io.Discard, c)
			return
		}
		_, _ = c.Write([]byte("S"))
		serveTLS(c, cfg)
	}
}

func fakeCfg(t *testing.T, mutate func(*tls.Config)) *tls.Config {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{chainFor(t, elliptic.P256(), false)}}
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

func stOpts(f *fakeServer, proto starttls.Protocol, mutate func(*Options)) Options {
	return probeOpts(f.port, func(o *Options) {
		o.StartTLS = proto
		if mutate != nil {
			mutate(o)
		}
	})
}

func TestProbeSTARTTLSHybridServer(t *testing.T) {
	f := startFake(t, smtpHandler("ok", fakeCfg(t, nil)))
	r := Probe(context.Background(), stOpts(f, starttls.SMTP, func(o *Options) { o.Require = RequireHybrid }))
	if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred {
		t.Fatalf("posture %s mode %s; results %+v", r.Posture, r.Mode, r.Results)
	}
	if r.StartTLS != "smtp" {
		t.Errorf("report StartTLS = %q", r.StartTLS)
	}
	if len(r.Results) == 0 || r.Results[0].ID != "TLS-STARTTLS" {
		t.Fatalf("TLS-STARTTLS must lead the results: %+v", r.Results)
	}
	if res := r.Results[0]; res.Status != check.Pass || res.Evidence != check.EvidenceHandshake {
		t.Errorf("TLS-STARTTLS = %s / %s (%s)", res.Status, res.Evidence, res.Detail)
	}
	present(t, r, map[string]check.Status{"TLS-KEX-X25519MLKEM768": check.Pass, "TLS-REQUIRE": check.Pass, "TLS-13": check.Pass})
	n := 0
	for _, res := range r.Results {
		if res.ID == "TLS-STARTTLS" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("TLS-STARTTLS appears %d times", n)
	}
	// Every connection, raw and library probes alike, went through the dialogue.
	if got := f.badOpen.Load(); got != 0 {
		t.Errorf("%d connections skipped the STARTTLS dialogue", got)
	}
	if got := f.conns.Load(); got <= 3 {
		t.Errorf("the standard profile opened only %d connections", got)
	}
}

func TestProbeSTARTTLSClassicalServer(t *testing.T) {
	f := startFake(t, smtpHandler("ok", fakeCfg(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })))
	r := Probe(context.Background(), stOpts(f, starttls.SMTP, nil))
	if r.Posture != check.PostureClassical {
		t.Fatalf("posture %s; results %+v", r.Posture, r.Results)
	}
	present(t, r, map[string]check.Status{"TLS-STARTTLS": check.Pass, "TLS-KEX-X25519MLKEM768": check.Fail})
}

func TestProbeSTARTTLSNotOfferedIsPlaintext(t *testing.T) {
	f := startFake(t, smtpHandler("nostarttls", nil))
	r := Probe(context.Background(), stOpts(f, starttls.SMTP, func(o *Options) { o.Require = RequireHybrid; o.Score = true }))
	if r.Posture != check.PostureClassical || r.Mode != check.ModeClassicalOnly {
		t.Fatalf("posture %s mode %s", r.Posture, r.Mode)
	}
	res := r.Find("TLS-STARTTLS")
	if res == nil || res.Status != check.Fail || res.Evidence != check.EvidenceReply || res.Fix == "" {
		t.Fatalf("TLS-STARTTLS = %+v", res)
	}
	if !strings.Contains(res.Raw, "STARTTLS capability") || !strings.Contains(res.Detail, "plaintext") {
		t.Errorf("the finding does not say what was seen: %+v", res)
	}
	if req := r.Find("TLS-REQUIRE"); req == nil || req.Status != check.Fail || req.Fix != res.Fix {
		t.Errorf("--require must fail on a plaintext port, and point at the real fix: %+v", req)
	}
	absent(t, r, "TLS-13", "TLS-KEX-X25519MLKEM768", "TLS-CERT")
	// Only the first wave ran: nothing was probed beyond what proved the refusal.
	if got := f.conns.Load(); got != 3 {
		t.Errorf("%d connections, want the 3 of the first wave", got)
	}
	if r.Score != nil {
		t.Error("a plaintext port has no score")
	}
	notes := strings.Join(r.Notes, "|")
	if !strings.Contains(notes, "no TLS is offered") || !strings.Contains(notes, "score not computed") {
		t.Errorf("notes: %v", r.Notes)
	}
}

// A refusal for a temporary reason, a block or a timeout is not proof that the
// server is plaintext: the posture stays unknown, so a CI gate cannot read a
// blocked scanner as a finding, nor as a pass.
func TestProbeSTARTTLSInconclusiveFailuresAreUnknown(t *testing.T) {
	cases := map[string]string{"greeting refused": "greet554", "STARTTLS refused with 454": "refuse454"}
	for name, mode := range cases {
		t.Run(name, func(t *testing.T) {
			f := startFake(t, smtpHandler(mode, nil))
			r := Probe(context.Background(), stOpts(f, starttls.SMTP, nil))
			if r.Posture != check.PostureUnknown {
				t.Fatalf("posture %s", r.Posture)
			}
			res := r.Find("TLS-STARTTLS")
			if res == nil || res.Status != check.Unknown || res.Evidence != "" || !strings.Contains(res.Raw, "starttls smtp") {
				t.Fatalf("TLS-STARTTLS = %+v", res)
			}
			present(t, r, map[string]check.Status{"TLS-13": check.Unknown})
			if got := f.conns.Load(); got != 3 {
				t.Errorf("%d connections, want 3", got)
			}
		})
	}
}

func TestProbeSTARTTLSUnreachableIsUnknown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.StartTLS = starttls.SMTP }))
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture %s", r.Posture)
	}
	res := r.Find("TLS-STARTTLS")
	if res == nil || res.Status != check.Unknown || !strings.Contains(res.Raw, "connecting") {
		t.Fatalf("TLS-STARTTLS = %+v", res)
	}
}

func TestProbeSTARTTLSPostgres(t *testing.T) {
	f := startFake(t, pgHandler("ok", fakeCfg(t, nil)))
	r := Probe(context.Background(), stOpts(f, starttls.Postgres, nil))
	if r.Posture != check.PosturePQ || r.StartTLS != "postgres" {
		t.Fatalf("posture %s, starttls %q; results %+v", r.Posture, r.StartTLS, r.Results)
	}
	present(t, r, map[string]check.Status{"TLS-STARTTLS": check.Pass})
	if got := f.badOpen.Load(); got != 0 {
		t.Errorf("%d connections did not open with an SSLRequest", got)
	}

	n := startFake(t, pgHandler("N", nil))
	r = Probe(context.Background(), stOpts(n, starttls.Postgres, nil))
	if r.Posture != check.PostureClassical {
		t.Fatalf("a server with ssl off: posture %s", r.Posture)
	}
	present(t, r, map[string]check.Status{"TLS-STARTTLS": check.Fail})
	if res := r.Find("TLS-STARTTLS"); res == nil || !strings.Contains(res.Fix, "ssl = on") {
		t.Errorf("fix: %+v", res)
	}
}

func TestProbeSTARTTLSUnknownProtocol(t *testing.T) {
	f := startFake(t, smtpHandler("ok", fakeCfg(t, nil)))
	r := Probe(context.Background(), stOpts(f, starttls.Protocol("gopher"), nil))
	res := r.Find("TLS-STARTTLS")
	if res == nil || res.Status != check.Unknown || !strings.Contains(res.Detail, "gopher") || r.Posture != check.PostureUnknown {
		t.Fatalf("got %+v (posture %s)", res, r.Posture)
	}
	if got := f.conns.Load(); got != 0 {
		t.Errorf("%d connections for a protocol that does not exist", got)
	}
}

func TestSTARTTLSOptions(t *testing.T) {
	o := Options{Host: "x", Port: 25, StartTLS: starttls.SMTP, Helo: "scan.example.org", Dialer: &net.Dialer{}}.normalized()
	d, ok := o.Dialer.(*starttls.Dialer)
	if !ok || d.Proto != starttls.SMTP || d.Helo != "scan.example.org" {
		t.Fatalf("dialer %T %+v", o.Dialer, o.Dialer)
	}
	if o.PerTarget != defaultPerTargetStartTLS || cap(o.sem) != defaultPerTargetStartTLS {
		t.Errorf("per-target = %d; mail servers get the gentle default", o.PerTarget)
	}
	if again := o.normalized(); again.Dialer != o.Dialer {
		t.Error("normalizing twice wrapped the dialer twice")
	}
	if o := (Options{StartTLS: starttls.SMTP, PerTarget: 6, Dialer: &net.Dialer{}}).normalized(); o.PerTarget != 6 {
		t.Errorf("an explicit per-target was overwritten: %d", o.PerTarget)
	}
	plain := Options{Host: "x", Port: 443, Dialer: &net.Dialer{}}.normalized()
	if _, wrapped := plain.Dialer.(*starttls.Dialer); wrapped || plain.PerTarget != defaultPerTarget {
		t.Errorf("a TLS-from-the-first-byte target must be left alone: %T, per-target %d", plain.Dialer, plain.PerTarget)
	}
}

func TestProbeSTARTTLSDefaultsToTwoConnections(t *testing.T) {
	f := startFake(t, smtpHandler("ok", fakeCfg(t, nil)))
	g := &gaugeDialer{}
	r := Probe(context.Background(), stOpts(f, starttls.SMTP, func(o *Options) { o.Dialer = g; o.Profile = ProfileThorough }))
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s", r.Posture)
	}
	if got := g.max.Load(); got < 1 || got > defaultPerTargetStartTLS {
		t.Errorf("%d connections open at once, the default for a STARTTLS port is %d", got, defaultPerTargetStartTLS)
	}
}

func TestApplyControlFailureDemotesASTARTTLSRefusal(t *testing.T) {
	rep := check.New("tls", "mx.example:25")
	se := &starttls.Error{Proto: starttls.SMTP, Msg: "no capability", Err: starttls.ErrNotOffered}
	refusedReport(rep, Options{StartTLS: starttls.SMTP, Require: RequireHybrid}, se)
	if rep.Posture != check.PostureClassical {
		t.Fatalf("posture %s", rep.Posture)
	}
	ApplyControlFailure(rep, errors.New("boom"))
	if rep.Posture != check.PostureUnknown || rep.Mode != check.ModeUnknown {
		t.Errorf("posture %s mode %s after a failed control", rep.Posture, rep.Mode)
	}
	present(t, rep, map[string]check.Status{"TLS-STARTTLS": check.Unknown, "TLS-REQUIRE": check.Unknown})
}

func TestEverySTARTTLSProtocolHasFix(t *testing.T) {
	for _, p := range starttls.Protocols() {
		if startTLSFix[p] == "" {
			t.Errorf("startTLSFix[%q] is empty", p)
		}
	}
}
