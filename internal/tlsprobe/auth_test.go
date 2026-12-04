package tlsprobe

import (
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestTLSAuth(t *testing.T) {
	pq := leafChain(day("2026-06-01"), 90, certinfo.TierPostQuantum)
	underRSA := leafChain(day("2026-06-01"), 90, certinfo.TierPostQuantum)
	underRSA.ClassicalSigner = "leaf carries a classical SHA256-RSA signature"
	ec := leafChain(day("2026-06-01"), 90, certinfo.TierClassicalEC)
	odd := leafChain(day("2026-06-01"), 90, certinfo.TierUnknown)
	mldsaPass := &check.Result{ID: "TLS-MLDSA", Status: check.Pass}
	mldsaInfo := &check.Result{ID: "TLS-MLDSA", Status: check.Info}
	for _, tc := range []struct {
		name  string
		chain *certinfo.Chain
		mldsa *check.Result
		want  string
	}{
		{"no chain", nil, nil, check.AuthUnknown},
		{"post-quantum chain", pq, nil, check.AuthPQ},
		{"post-quantum keys under a classical root", underRSA, nil, check.AuthClassical},
		{"classical chain", ec, mldsaInfo, check.AuthClassical},
		{"classical chain, ML-DSA on request", ec, mldsaPass, check.AuthPQAvailable},
		{"unrecognised algorithm", odd, nil, check.AuthUnknown},
		{"no chain, ML-DSA on request", nil, mldsaPass, check.AuthPQAvailable},
	} {
		if got := tlsAuth(tc.chain, tc.mldsa); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestChainResultClassicalSignerAndMissingIssuer(t *testing.T) {
	ch := leafChain(day("2026-06-01"), 90, certinfo.TierPostQuantum)
	ch.ClassicalSigner = "pq-leaf.test carries a classical SHA256-RSA signature from its issuer"
	got := chainResult(ch)
	if got.Status != check.Info || got.Fix == "" || !strings.Contains(got.Detail, "SHA256-RSA") {
		t.Fatalf("%+v", got)
	}
	ch = leafChain(day("2026-06-01"), 90, certinfo.TierInterim)
	ch.TrustChecked, ch.TrustErr, ch.MissingIssuer = true, "x509: certificate signed by unknown authority", true
	if got := chainResult(ch); !strings.Contains(got.Detail, "incomplete as served") {
		t.Fatalf("%q", got.Detail)
	}
}

func TestLifetimeResultDoesNotCallUntrustedPrivate(t *testing.T) {
	ch := leafChain(day("2026-06-01"), 365, certinfo.TierInterim)
	ch.TrustChecked = true // checked, not trusted
	got := lifetimeResult(ch)
	if got.Status != check.Info || !strings.Contains(got.Detail, "incomplete chain") || strings.Contains(got.Detail, "may be a private CA") {
		t.Fatalf("%q", got.Detail)
	}
	ch.TrustChecked = false
	if got := lifetimeResult(ch); !strings.Contains(got.Detail, "could not be checked") {
		t.Fatalf("%q", got.Detail)
	}
}
