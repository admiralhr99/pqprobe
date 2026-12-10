package tlsprobe

import (
	"os"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

func TestQUICResult(t *testing.T) {
	sh := func(g uint16, n int) *rawtls.QUICOutcome {
		return &rawtls.QUICOutcome{Answered: true, Version: 0x0304, Group: g, ShareLen: n}
	}
	addrChanged := &rawtls.QUICOutcome{Answered: true, HasClose: true, CloseCode: 1, CloseReason: "Peer address changed before handshake is complete"}
	timeout := os.ErrDeadlineExceeded
	cases := []struct {
		name string
		qo   quicOutcome
		want check.Status
		ev   string
		sub  string
	}{
		{"hybrid accepted", quicOutcome{hybrid: sh(rawtls.GroupX25519MLKEM768, 1120), hyTries: 1}, check.Pass, check.EvidenceKeyShare, "accepted X25519MLKEM768"},
		{"hybrid asked for", quicOutcome{hybrid: &rawtls.QUICOutcome{Answered: true, HRR: true, HRRGroup: rawtls.GroupX25519MLKEM768}}, check.Pass, check.EvidenceHRR, "HelloRetryRequest"},
		{"other group asked for", quicOutcome{hybrid: &rawtls.QUICOutcome{Answered: true, HRR: true, HRRGroup: rawtls.GroupSecp256r1}}, check.Info, check.EvidenceHRR, "asked for secp256r1"},
		{"wrong share size", quicOutcome{hybrid: sh(rawtls.GroupX25519MLKEM768, 32)}, check.Warn, check.EvidenceKeyShare, "unexpected 32-byte"},
		{"classical over QUIC", quicOutcome{hybrid: sh(rawtls.GroupX25519, 32)}, check.Info, check.EvidenceKeyShare, "selected x25519"},
		{"version negotiation", quicOutcome{hybrid: &rawtls.QUICOutcome{Answered: true, VersionNeg: true}}, check.Info, check.EvidenceServerHello, "Version Negotiation"},
		{"TLS alert", quicOutcome{hybrid: &rawtls.QUICOutcome{Answered: true, HasClose: true, HasAlert: true, Alert: 40}}, check.Info, check.EvidenceAlert, "alert 40"},
		{"silent large, small answered", quicOutcome{hybrid: &rawtls.QUICOutcome{}, hyErr: timeout, hyTries: 2, classic: sh(rawtls.GroupX25519, 32)},
			check.Warn, check.EvidenceComparison, "got no answer in 2 attempts"},
		{"silent large, small HRR", quicOutcome{hybrid: &rawtls.QUICOutcome{}, hyErr: timeout, hyTries: 2, classic: &rawtls.QUICOutcome{Answered: true, HRR: true, HRRGroup: rawtls.GroupSecp256r1}},
			check.Warn, check.EvidenceComparison, "got no answer in 2 attempts"},
		{"silent large, small alert", quicOutcome{hybrid: &rawtls.QUICOutcome{}, hyErr: timeout, hyTries: 2, classic: &rawtls.QUICOutcome{Answered: true, HasClose: true, HasAlert: true, Alert: 112}},
			check.Warn, check.EvidenceComparison, "got no answer in 2 attempts"},
		{"port re-mapped on large, small answered", quicOutcome{hybrid: addrChanged, hyTries: 2, classic: sh(rawtls.GroupX25519, 32)},
			check.Warn, check.EvidenceComparison, "Peer address changed"},
		{"transport close, nothing to compare", quicOutcome{hybrid: addrChanged, hyTries: 2, classic: &rawtls.QUICOutcome{}, clErr: timeout},
			check.Unknown, "", "no verdict"},
		{"no QUIC at all", quicOutcome{hybrid: &rawtls.QUICOutcome{}, hyErr: timeout, hyTries: 2, classic: &rawtls.QUICOutcome{}, clErr: timeout},
			check.Info, "", "no QUIC v1"},
	}
	for _, c := range cases {
		r := quicResult(c.qo)
		if r.ID != "TLS-QUIC-PQ" || r.Status != c.want || r.Evidence != c.ev || !strings.Contains(r.Detail, c.sub) {
			t.Errorf("%s: %s %q %q", c.name, r.Status, r.Evidence, r.Detail)
		}
	}
}

func TestQUICDecisive(t *testing.T) {
	for _, c := range []struct {
		q    *rawtls.QUICOutcome
		want bool
	}{
		{nil, false},
		{&rawtls.QUICOutcome{}, false},
		{&rawtls.QUICOutcome{Answered: true, HasClose: true, CloseCode: 1}, false}, // transport close: try again
		{&rawtls.QUICOutcome{Answered: true, Retried: true}, false},
		{&rawtls.QUICOutcome{Answered: true, Group: rawtls.GroupX25519}, true},
		{&rawtls.QUICOutcome{Answered: true, HRR: true}, true},
		{&rawtls.QUICOutcome{Answered: true, VersionNeg: true}, true},
		{&rawtls.QUICOutcome{Answered: true, HasClose: true, HasAlert: true, Alert: 40}, true},
	} {
		if got := quicDecisive(c.q); got != c.want {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
}
