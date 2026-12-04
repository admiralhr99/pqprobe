package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

// The two leaves were issued with OpenSSL 4.1.0 from the same ML-DSA-65 key:
// one by an RSA-3072 root (sha256WithRSAEncryption), one by an ML-DSA-44 root.
// Only the leaf is served, as a server normally does with a root-issued leaf.

func TestPostQuantumKeyUnderClassicalRootIsNotPQ(t *testing.T) {
	c := Analyze([][]byte{readDER(t, "ml-dsa-65-leaf-rsa-root.der")}, Options{})
	if c.Weakest != TierPostQuantum {
		t.Fatalf("weakest %s", c.Weakest)
	}
	if c.PostQuantum() || !strings.Contains(c.ClassicalSigner, "SHA256-RSA") {
		t.Fatalf("classical signer not flagged: %q", c.ClassicalSigner)
	}
	if !c.MissingIssuer {
		t.Fatal("the root-issued leaf was served alone, its issuer is missing")
	}
	if got := c.Describe(); got != "leaf ML-DSA-65 (signed SHA256-RSA)" {
		t.Fatalf("Describe = %q", got)
	}
}

func TestPostQuantumChainEndToEnd(t *testing.T) {
	c := Analyze([][]byte{readDER(t, "ml-dsa-65-leaf-ml-dsa-root.der")}, Options{})
	if !c.PostQuantum() || c.ClassicalSigner != "" {
		t.Fatalf("post-quantum chain rejected: %q", c.ClassicalSigner)
	}
	if c.Certs[0].SigAlg != "ML-DSA-44" || !c.Certs[0].SigIsPQ() {
		t.Fatalf("sig %q", c.Certs[0].SigAlg)
	}
	// A self-signed ML-DSA certificate signs itself.
	if self := Analyze([][]byte{readDER(t, "ml-dsa-44.der")}, Options{}); !self.PostQuantum() || self.MissingIssuer {
		t.Fatalf("self-signed: pq=%v missing=%v", self.PostQuantum(), self.MissingIssuer)
	}
}

func TestMissingIssuerOnlyWhenTheIssuerWasNotServed(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	interKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := mint(t, "root", true, 30, now, rootKey, x509.ECDSAWithSHA384, nil)
	inter := mint(t, "inter", true, 30, now, interKey, x509.ECDSAWithSHA384, &root)
	leaf := mint(t, "leaf", false, 30, now, leafKey, x509.ECDSAWithSHA384, &inter)

	if c := Analyze([][]byte{leaf.der, inter.der}, Options{}); c.MissingIssuer {
		t.Fatal("issuer served, flagged missing")
	}
	if c := Analyze([][]byte{leaf.der}, Options{}); !c.MissingIssuer {
		t.Fatal("issuer not served, not flagged")
	}
	// Classical chains never carry ClassicalSigner: their weakest key already says it.
	if c := Analyze([][]byte{leaf.der, inter.der}, Options{}); c.ClassicalSigner != "" || c.PostQuantum() {
		t.Fatalf("classical chain: %q", c.ClassicalSigner)
	}
}
