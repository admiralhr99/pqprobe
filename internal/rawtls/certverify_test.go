package rawtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func selfSigned(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cv.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Each classical TLS 1.3 scheme verifies over the RFC 8446 content, and a
// signature over another transcript fails rather than passing or being
// called unsupported.
func TestCheckCertVerifyClassical(t *testing.T) {
	transcript := []byte("client hello | server hello | ... | certificate")
	other := []byte("a different transcript")
	content := certVerifyContent(sha256.New, transcript)

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	d256 := sha256.Sum256(content)
	ecSig, _ := ecdsa.SignASN1(rand.Reader, ecKey, d256[:])
	edSig := ed25519.Sign(edKey, content)
	d512 := sha512.Sum512(content)
	pssSig, _ := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA512, d512[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})

	for _, tc := range []struct {
		name   string
		leaf   []byte
		scheme uint16
		sig    []byte
	}{
		{"ecdsa p256", selfSigned(t, ecKey), SigECDSAP256SHA256, ecSig},
		{"ed25519", selfSigned(t, edKey), SigEd25519, edSig},
		{"rsa pss sha512", selfSigned(t, rsaKey), SigRSAPSSRSAESHA512, pssSig},
	} {
		if got, why := checkCertVerify(tc.leaf, tc.scheme, tc.sig, sha256.New, transcript); got != SigCheckVerified {
			t.Errorf("%s: %s (%s)", tc.name, got, why)
		}
		if got, _ := checkCertVerify(tc.leaf, tc.scheme, tc.sig, sha256.New, other); got != SigCheckFailed {
			t.Errorf("%s over another transcript: %s", tc.name, got)
		}
	}
	// Scheme and key that do not match fail; PKCS#1 v1.5 is not a TLS 1.3 scheme.
	if got, _ := checkCertVerify(selfSigned(t, ecKey), SigEd25519, edSig, sha256.New, transcript); got != SigCheckFailed {
		t.Errorf("mismatched scheme: %s", got)
	}
	if got, _ := checkCertVerify(selfSigned(t, rsaKey), SigRSAPKCS1SHA256, pssSig, sha256.New, transcript); got != SigCheckFailed {
		t.Errorf("PKCS#1 v1.5: %s", got)
	}
	// Ed448 has no verifier: not verified, never failed.
	if got, _ := checkCertVerify(selfSigned(t, ecKey), SigEd448, ecSig, sha256.New, transcript); got != SigCheckUnsupported {
		t.Errorf("ed448: %s", got)
	}
	if got, _ := checkCertVerify(nil, SigEd25519, edSig, sha256.New, transcript); got != SigCheckUnsupported {
		t.Errorf("no certificate: %s", got)
	}
}
