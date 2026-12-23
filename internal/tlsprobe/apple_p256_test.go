package tlsprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// mintCert issues a certificate with a key on curve, signed by parent (or
// self-signed when parent is nil), valid from notBefore.
func mintCert(t *testing.T, cn string, curve elliptic.Curve, isCA bool, notBefore time.Time, parent *testCA) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notBefore.AddDate(1, 0, 0),
		IsCA: isCA, BasicConstraintsValid: true,
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{c, key}
}

func TestChainP256AppleV21(t *testing.T) {
	root := mintCert(t, "Root P-384", elliptic.P384(), true, day("2020-01-01"), nil)
	oldP256 := mintCert(t, "Old P-256 CA", elliptic.P256(), true, day("2024-01-01"), &root)
	newP256 := mintCert(t, "New P-256 CA", elliptic.P256(), true, day("2026-12-20"), &root)
	p384 := mintCert(t, "P-384 CA", elliptic.P384(), true, day("2024-01-01"), &oldP256)
	state := func(certs ...testCA) *tls.ConnectionState {
		st := &tls.ConnectionState{}
		for _, c := range certs {
			st.PeerCertificates = append(st.PeerCertificates, c.cert)
		}
		return st
	}

	// Issued before the cutoffs by a P-256 CA: flagged, no violation.
	leafOld := mintCert(t, "a.example", elliptic.P256(), false, day("2026-11-01"), &oldP256)
	res := chainP256(state(leafOld, oldP256), nil)
	if res.Status != check.Warn || strings.Contains(res.Detail, "violation") {
		t.Fatalf("old P-256 chain: %+v", res)
	}

	// A leaf signed by the P-256 CA after 2027-01-15 breaks Apple's rule.
	leafNew := mintCert(t, "b.example", elliptic.P256(), false, day("2027-02-01"), &oldP256)
	res = chainP256(state(leafNew, oldP256), nil)
	if !strings.Contains(res.Detail, "leaf was signed on 2027-02-01 by the P-256 key of Old P-256 CA") {
		t.Fatalf("leaf after the subscriber cutoff: %+v", res)
	}

	// The same date but a P-384 issuer: the P-256 CA higher up did not sign
	// the leaf, so no subscriber violation (only the P-256 CA is flagged).
	leafP384 := mintCert(t, "c.example", elliptic.P256(), false, day("2027-02-01"), &p384)
	res = chainP256(state(leafP384, p384, oldP256), nil)
	if res.Status != check.Warn || strings.Contains(res.Detail, "leaf was signed") {
		t.Fatalf("a P-384 issuer under a P-256 CA: %+v", res)
	}

	// A P-256 subordinate CA signed after 2026-12-10 breaks the sub-CA rule.
	leaf := mintCert(t, "d.example", elliptic.P384(), false, day("2026-12-21"), &newP256)
	res = chainP256(state(leaf, newP256), nil)
	if !strings.Contains(res.Detail, "subordinate CA New P-256 CA was signed on 2026-12-20") || strings.Contains(res.Detail, "leaf was signed") {
		t.Fatalf("new P-256 sub-CA: %+v", res)
	}

	// No P-256 anywhere: info.
	if res = chainP256(state(mintCert(t, "e.example", elliptic.P384(), false, day("2027-02-01"), &root), root), nil); res.Status != check.Info {
		t.Fatalf("P-384 chain: %+v", res)
	}
}
