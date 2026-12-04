package tlsprobe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// chainFor builds leaf+CA where the CA key uses the given curve and returns a
// tls.Certificate serving both (leaf first).
func chainFor(t *testing.T, caCurve elliptic.Curve, withCA bool) tls.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(caCurve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Issuing CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	der := [][]byte{leafDER}
	if withCA {
		der = append(der, caDER)
	}
	return tls.Certificate{Certificate: der, PrivateKey: leafKey}
}

func TestChainP256CAIsFlagged(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{Certificates: []tls.Certificate{chainFor(t, elliptic.P256(), true)}}))
	res := r.Find("TLS-CHAIN-P256-CA")
	if res == nil || res.Status != check.Warn || res.Fix == "" {
		t.Fatalf("P-256 CA should warn: %+v", res)
	}
	if r.Posture != check.PosturePQ {
		t.Fatalf("an authentication advisory must not change the KEX posture, got %s", r.Posture)
	}
}

func TestChainP384CAIsNotFlagged(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{Certificates: []tls.Certificate{chainFor(t, elliptic.P384(), true)}}))
	if res := r.Find("TLS-CHAIN-P256-CA"); res == nil || res.Status != check.Info {
		t.Fatalf("P-384 CA should be info: %+v", res)
	}
}

func TestChainLeafOnlyIsInfo(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{Certificates: []tls.Certificate{chainFor(t, elliptic.P256(), false)}}))
	res := r.Find("TLS-CHAIN-P256-CA")
	if res == nil || res.Status != check.Info {
		t.Fatalf("leaf-only chain should be info: %+v", res)
	}
}
