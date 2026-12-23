package tlsprobe

import (
	"crypto/elliptic"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// A root that is not served is still a CA key in the chain: Chrome, Edge and
// Windows check it too. trustAnchor finds it in the trust store.
func TestChainP256RootFromTrustStore(t *testing.T) {
	now := day("2026-12-23")
	p256Root := mintCert(t, "Root P-256", elliptic.P256(), true, day("2026-01-01"), nil)
	inter := mintCert(t, "Issuing P-384", elliptic.P384(), true, day("2026-02-01"), &p256Root)
	leaf := mintCert(t, "leaf.example", elliptic.P384(), false, day("2026-06-01"), &inter)
	pool := x509.NewCertPool()
	pool.AddCert(p256Root.cert)
	chain := []*x509.Certificate{leaf.cert, inter.cert}

	anchor := trustAnchor(chain, pool, now)
	if anchor == nil || !anchor.Equal(p256Root.cert) {
		t.Fatalf("trustAnchor = %v, want the P-256 root", anchor)
	}
	res := chainP256Anchor(chain, anchor)
	if res.Status != check.Warn || !strings.Contains(res.Detail, "Root P-256 (the root, from the trust store)") ||
		!strings.Contains(res.Detail, "Windows removes trust in P-256 root certificates on "+WindowsP256RootDate) {
		t.Fatalf("P-256 root not flagged: %+v", res)
	}
	if !strings.Contains(res.Fix, "the root included") {
		t.Errorf("fix should name the root: %q", res.Fix)
	}

	// A P-384 root: nothing to flag, and the detail says the root was checked.
	p384Root := mintCert(t, "Root P-384", elliptic.P384(), true, day("2026-01-01"), nil)
	inter2 := mintCert(t, "Issuing RSA-free", elliptic.P384(), true, day("2026-02-01"), &p384Root)
	leaf2 := mintCert(t, "leaf2.example", elliptic.P256(), false, day("2026-06-01"), &inter2)
	pool2 := x509.NewCertPool()
	pool2.AddCert(p384Root.cert)
	chain2 := []*x509.Certificate{leaf2.cert, inter2.cert}
	res = chainP256Anchor(chain2, trustAnchor(chain2, pool2, now))
	if res.Status != check.Info || !strings.Contains(res.Detail, "the root (Root P-384, from the trust store) included") {
		t.Fatalf("P-384 root: %+v", res)
	}

	// A chain that does not verify gives no anchor, and the old wording stays.
	if a := trustAnchor(chain2, pool, now); a != nil {
		t.Fatalf("unverifiable chain gave anchor %v", a.Subject)
	}
	// A served root is read from the chain, not looked up.
	if a := trustAnchor([]*x509.Certificate{leaf.cert, inter.cert, p256Root.cert}, pool, now); a != nil {
		t.Fatal("served root should not be looked up again")
	}
	if res := chainP256Anchor([]*x509.Certificate{leaf.cert, inter.cert, p256Root.cert}, nil); res.Status != check.Warn ||
		!strings.Contains(res.Detail, WindowsP256RootDate) {
		t.Fatalf("served P-256 root: %+v", res)
	}
	_ = time.Now
}
