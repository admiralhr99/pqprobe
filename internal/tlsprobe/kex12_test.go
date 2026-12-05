package tlsprobe

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestRSAKexRefusedByDefaultServer(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{}))
	if s := status(t, r, "TLS-12-RSA-KEX"); s != check.Pass {
		t.Fatalf("TLS-12-RSA-KEX = %s; %+v", s, r.Find("TLS-12-RSA-KEX"))
	}
	if s := status(t, r, "TLS-12-ACCEPTED"); s != check.Info {
		t.Fatalf("TLS-12-ACCEPTED = %s", s)
	}
}

func TestRSAKexAcceptedWarnsButKeepsPosture(t *testing.T) {
	cfg := &tls.Config{CipherSuites: []uint16{
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}}
	r := probe(t, startServer(t, cfg))
	res := r.Find("TLS-12-RSA-KEX")
	if res == nil || res.Status != check.Warn || res.Fix == "" || res.Evidence != check.EvidenceHandshake {
		t.Fatalf("static RSA not reported: %+v", res)
	}
	if r.Posture != check.PosturePQ {
		t.Fatalf("RSA kex changed the KEX posture to %s", r.Posture)
	}
}

func TestTLS13OnlyServerHasNoRSAKexAndNoTLS12Note(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{MinVersion: tls.VersionTLS13}))
	if s := status(t, r, "TLS-12-RSA-KEX"); s != check.Pass {
		t.Fatalf("TLS-12-RSA-KEX = %s; %+v", s, r.Find("TLS-12-RSA-KEX"))
	}
	if r.Find("TLS-12-ACCEPTED") != nil {
		t.Fatal("TLS-12-ACCEPTED reported for a TLS 1.3-only server")
	}
}

// The controlled-negative rule: an alert counts against a group only when a
// TLS 1.3 handshake completed with some probe on the same server.
func TestAlertsWithoutAnyTLS13HandshakeAreUnknownNotFail(t *testing.T) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP384}}
	r := probe(t, startServer(t, cfg))
	for _, id := range []string{"TLS-KEX-X25519MLKEM768", "TLS-KEX-SECP256R1MLKEM768"} {
		if s := status(t, r, id); s == check.Fail || s == check.Pass {
			t.Fatalf("%s = %s without any completed TLS 1.3 handshake; %+v", id, s, r.Find(id))
		}
	}
	if r.Posture == check.PostureClassical || r.Posture == check.PosturePQ {
		t.Fatalf("posture = %s; want unknown", r.Posture)
	}
}

func TestTLS12ResultsPure(t *testing.T) {
	ok := outcome{state: &tls.ConnectionState{}}
	alert := outcome{err: errors.New("remote error: tls: handshake failure")}
	version := outcome{err: errors.New("remote error: tls: protocol version not supported")}
	timeout := outcome{err: errors.New("i/o timeout")}
	find := func(rs []check.Result, id string) *check.Result {
		for i := range rs {
			if rs[i].ID == id {
				return &rs[i]
			}
		}
		return nil
	}
	cases := []struct {
		name     string
		t12, rsa outcome
		tls13    bool
		want     check.Status
		wantNote bool
	}{
		{"rsa accepted", ok, ok, true, check.Warn, true},
		{"tls12 ok, rsa refused", ok, alert, true, check.Pass, true},
		{"tls12 refused by version", version, version, true, check.Pass, false},
		{"tls12 refused by alert", alert, alert, true, check.Pass, false},
		{"rsa timeout is unknown", ok, timeout, true, check.Unknown, true},
		{"unreachable is unknown", timeout, timeout, false, check.Unknown, false},
	}
	for _, c := range cases {
		rs := tls12Results(c.t12, c.rsa, c.tls13, 0)
		got := find(rs, "TLS-12-RSA-KEX")
		if got == nil || got.Status != c.want {
			t.Errorf("%s: RSA-KEX = %+v, want %s", c.name, got, c.want)
		}
		if (find(rs, "TLS-12-ACCEPTED") != nil) != c.wantNote {
			t.Errorf("%s: TLS-12-ACCEPTED presence = %v, want %v", c.name, !c.wantNote, c.wantNote)
		}
	}
}

func TestNSANotApplicableIsDerived(t *testing.T) {
	if e := nsaAlignment(false, false).Evidence; e != check.EvidenceDerived {
		t.Fatalf("evidence = %q", e)
	}
}
