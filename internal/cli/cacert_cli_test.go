package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadCACert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqprobe test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	a, _, _ := testApp()
	if err := a.loadCACert(); err != nil || a.roots != nil {
		t.Fatalf("no flag: system roots (nil pool) expected: %v %v", err, a.roots)
	}
	a.o.caCert = good
	if err := a.loadCACert(); err != nil || a.roots == nil {
		t.Fatalf("bundle not loaded: %v", err)
	}
	if _, err := root.Verify(x509.VerifyOptions{Roots: a.roots}); err != nil {
		t.Fatalf("the bundle's root must be trusted: %v", err)
	}
	a.o.caCert = junk
	if err := a.loadCACert(); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Fatalf("a file without certificates must be an error: %v", err)
	}
	a.o.caCert = filepath.Join(dir, "absent.pem")
	if err := a.loadCACert(); err == nil || !strings.Contains(err.Error(), "--ca-cert") {
		t.Fatalf("a missing file must be an error: %v", err)
	}
}
