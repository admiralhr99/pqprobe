package certinfo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readDER(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPostQuantumAndUnmodelledCertificates(t *testing.T) {
	for _, tc := range []struct {
		file, key, sig string
		tier           Tier
	}{
		{"ml-dsa-44.der", "ML-DSA-44", "ML-DSA-44", TierPostQuantum},
		{"ml-dsa-65.der", "ML-DSA-65", "ML-DSA-65", TierPostQuantum},
		{"ml-dsa-87.der", "ML-DSA-87", "ML-DSA-87", TierPostQuantum},
		{"slh-dsa-sha2-128s.der", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", TierPostQuantum},
		{"ed448.der", "Ed448", "OID 1.3.101.113", TierClassicalEC},
	} {
		t.Run(tc.file, func(t *testing.T) {
			c := Parse(readDER(t, tc.file))
			if c.ParseErr != "" {
				t.Fatalf("parse error: %s", c.ParseErr)
			}
			if c.Tier != tc.tier || c.KeyAlg != tc.key || c.SigAlg != tc.sig {
				t.Errorf("tier %s key %q sig %q; want %s %q %q", c.Tier, c.KeyAlg, c.SigAlg, tc.tier, tc.key, tc.sig)
			}
			if !c.SelfSigned || c.NotAfter.IsZero() || c.Days() != 30 {
				t.Errorf("self-signed=%v days=%d", c.SelfSigned, c.Days())
			}
		})
	}
}

func TestFallbackParseReadsTheRawStructure(t *testing.T) {
	var c Cert
	fallbackParse(&c, readDER(t, "ml-dsa-65.der"))
	if c.Tier != TierPostQuantum || c.KeyAlg != "ML-DSA-65" || c.SigAlg != "ML-DSA-65" || !c.SelfSigned || c.Days() != 30 {
		t.Fatalf("%+v", c)
	}
	c = Cert{Tier: TierUnknown}
	fallbackParse(&c, []byte{0x30, 0x03, 0x01, 0x01, 0x00}) // not a certificate
	if c.Tier != TierUnknown || c.KeyAlg != "" {
		t.Fatalf("garbage produced %+v", c)
	}
}

type issued struct {
	der  []byte
	cert *x509.Certificate
	key  crypto.Signer
}

func mint(t *testing.T, cn string, ca bool, days int, notBefore time.Time, key crypto.Signer, sigAlg x509.SignatureAlgorithm, parent *issued) issued {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetInt64(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},

		SignatureAlgorithm: sigAlg,
	}
	if ca {
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	}
	signer, signerCert := key, tmpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signer)
	if err != nil {
		t.Fatalf("%s: %v", cn, err)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{der: der, cert: x, key: key}
}

func ecKey(t *testing.T, c elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestClassicalTiers(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  crypto.Signer
		sig  x509.SignatureAlgorithm
		want Tier
		alg  string
	}{
		{"p256", ecKey(t, elliptic.P256()), 0, TierClassicalEC, "ECDSA-P-256"},
		{"p384", ecKey(t, elliptic.P384()), 0, TierInterim, "ECDSA-P-384"},
		{"p521", ecKey(t, elliptic.P521()), 0, TierInterim, "ECDSA-P-521"},
		{"ed25519", ed, 0, TierClassicalEC, "Ed25519"},
		{"rsa1024", rsaKey(t, 1024), 0, TierWeak, "RSA-1024"},
		{"rsa2048", rsaKey(t, 2048), 0, TierRSA2048, "RSA-2048"},
		{"rsa3072", rsaKey(t, 3072), 0, TierInterim, "RSA-3072"},
		{"rsa2048-sha1", rsaKey(t, 2048), x509.SHA1WithRSA, TierWeak, "RSA-2048"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Parse(mint(t, tc.name+".test", false, 90, now, tc.key, tc.sig, nil).der)
			if c.Tier != tc.want || c.KeyAlg != tc.alg {
				t.Fatalf("tier %s key %s, want %s %s", c.Tier, c.KeyAlg, tc.want, tc.alg)
			}
			if (c.Tier == TierWeak) != (c.WeakReason != "") {
				t.Errorf("weak reason %q for tier %s", c.WeakReason, c.Tier)
			}
		})
	}
}

func TestWeakestIgnoresServedRootButCountsLoneSelfSigned(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	root := mint(t, "Root", true, 3650, now, rsaKey(t, 2048), 0, nil)
	inter := mint(t, "Inter", true, 1000, now, ecKey(t, elliptic.P256()), 0, &root)
	leaf := mint(t, "leaf.test", false, 90, now, ecKey(t, elliptic.P384()), 0, &inter)

	c := Analyze([][]byte{leaf.der, inter.der, root.der}, Options{})
	if c.Weakest != TierClassicalEC || c.WeakestIndex != 1 {
		t.Fatalf("weakest %s at %d; the P-256 intermediate should win and the RSA-2048 root be ignored", c.Weakest, c.WeakestIndex)
	}
	if c.Leaf().KeyAlg != "ECDSA-P-384" {
		t.Fatalf("leaf %s", c.Leaf().KeyAlg)
	}

	// Without the intermediate the P-384 leaf is the weakest served link.
	if c := Analyze([][]byte{leaf.der}, Options{}); c.Weakest != TierInterim || c.WeakestIndex != 0 {
		t.Fatalf("leaf only: %s at %d", c.Weakest, c.WeakestIndex)
	}
	// A lone self-signed certificate is a leaf, not a root.
	if c := Analyze([][]byte{root.der}, Options{}); c.Weakest != TierRSA2048 || c.WeakestIndex != 0 {
		t.Fatalf("lone self-signed: %s at %d", c.Weakest, c.WeakestIndex)
	}
	if c := Analyze(nil, Options{}); c.Weakest != TierUnknown || c.WeakestIndex != -1 || c.Leaf() != nil {
		t.Fatalf("empty chain: %+v", c)
	}
}

func TestExpiryAndLifetime(t *testing.T) {
	now := time.Now()
	expired := mint(t, "old.test", false, 30, now.Add(-90*24*time.Hour), ecKey(t, elliptic.P256()), 0, nil)
	c := Analyze([][]byte{expired.der}, Options{Now: now})
	if !c.Expired || c.ExpiredWhat == "" || c.Leaf().Days() != 30 {
		t.Fatalf("expired=%v (%s) days=%d", c.Expired, c.ExpiredWhat, c.Leaf().Days())
	}
	fresh := mint(t, "new.test", false, 90, now.Add(-time.Hour), ecKey(t, elliptic.P256()), 0, nil)
	if c := Analyze([][]byte{fresh.der}, Options{Now: now}); c.Expired || c.Leaf().Days() != 90 {
		t.Fatalf("fresh certificate: expired=%v days=%d", c.Expired, c.Leaf().Days())
	}
	// "not yet valid" counts as outside the validity period too.
	future := mint(t, "soon.test", false, 30, now.Add(48*time.Hour), ecKey(t, elliptic.P256()), 0, nil)
	if c := Analyze([][]byte{future.der}, Options{Now: now}); !c.Expired {
		t.Fatal("a certificate that is not valid yet was accepted")
	}
	// Day counts round up: 90 days and one minute is 91 days.
	odd := mint(t, "odd.test", false, 90, now.Add(-time.Hour), ecKey(t, elliptic.P256()), 0, nil)
	odd.cert.NotAfter = odd.cert.NotAfter.Add(time.Minute)
	got := Cert{NotBefore: odd.cert.NotBefore, NotAfter: odd.cert.NotAfter}
	if got.Days() != 91 {
		t.Fatalf("days = %d, want 91", got.Days())
	}
}

func TestVerifyAgainstRoots(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	root := mint(t, "Test Root", true, 3650, now, ecKey(t, elliptic.P384()), 0, nil)
	inter := mint(t, "Test Inter", true, 1000, now, ecKey(t, elliptic.P384()), 0, &root)
	leaf := mint(t, "leaf.test", false, 90, now, ecKey(t, elliptic.P384()), 0, &inter)

	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	chain := [][]byte{leaf.der, inter.der}

	c := Analyze(chain, Options{Verify: true, Roots: pool})
	if !c.TrustChecked || !c.Trusted || c.TrustErr != "" {
		t.Fatalf("trusted chain: %+v", c)
	}

	other := x509.NewCertPool()
	other.AddCert(mint(t, "Other Root", true, 3650, now, ecKey(t, elliptic.P384()), 0, nil).cert)
	c = Analyze(chain, Options{Verify: true, Roots: other})
	if !c.TrustChecked || c.Trusted || c.TrustErr == "" {
		t.Fatalf("untrusted chain: %+v", c)
	}

	if c = Analyze(chain, Options{}); c.TrustChecked {
		t.Fatal("trust was checked without Verify")
	}

	// A self-signed ML-DSA certificate that is not a root: where crypto/x509
	// cannot verify ML-DSA (before Go 1.27) the chain stays unchecked rather than
	// untrusted; where it can, it is checked and untrusted.
	c = Analyze([][]byte{readDER(t, "ml-dsa-65.der")}, Options{Verify: true, Roots: pool})
	if x509VerifiesMLDSA(t) {
		if !c.TrustChecked || c.Trusted || c.TrustErr == "" {
			t.Fatalf("ML-DSA chain (x509 verifies ML-DSA): %+v", c)
		}
	} else if c.TrustChecked || c.TrustErr == "" {
		t.Fatalf("ML-DSA chain (x509 cannot verify ML-DSA): %+v", c)
	}
	if c.Weakest != TierPostQuantum {
		t.Fatalf("ML-DSA chain weakest = %s", c.Weakest)
	}
}

// x509VerifiesMLDSA reports whether the crypto/x509 this test is built with
// knows ML-DSA (Go 1.27 and later).
func x509VerifiesMLDSA(t *testing.T) bool {
	t.Helper()
	x, err := x509.ParseCertificate(readDER(t, "ml-dsa-44-trust-root.der"))
	return err == nil && x.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm && x.SignatureAlgorithm != x509.UnknownSignatureAlgorithm
}

// Built with a crypto/x509 that knows ML-DSA, a post-quantum chain is
// trust-checked like any other: trusted under its root, untrusted otherwise.
// The leaf and root were issued by OpenSSL 4.1.0.
func TestVerifyMLDSAChain(t *testing.T) {
	if !x509VerifiesMLDSA(t) {
		t.Skip("crypto/x509 of this Go cannot verify ML-DSA (needs Go 1.27)")
	}
	root, err := x509.ParseCertificate(readDER(t, "ml-dsa-44-trust-root.der"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	leaf := readDER(t, "ml-dsa-65-trust-leaf.der")
	c := Analyze([][]byte{leaf}, Options{Verify: true, Roots: pool})
	if !c.TrustChecked || !c.Trusted || !c.PostQuantum() {
		t.Fatalf("ML-DSA chain under its root: %+v", c)
	}
	c = Analyze([][]byte{leaf}, Options{Verify: true, Roots: x509.NewCertPool()})
	if !c.TrustChecked || c.Trusted || !c.MissingIssuer {
		t.Fatalf("ML-DSA chain without its root: %+v", c)
	}
}

func TestMaxLifetimeDays(t *testing.T) {
	d := func(y int, m time.Month, day int) time.Time { return time.Date(y, m, day, 0, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		issued time.Time
		want   int
	}{
		{d(2025, 6, 1), 398},
		{d(2026, 3, 14), 398},
		{d(2026, 3, 15), 200},
		{d(2027, 3, 14), 200},
		{d(2027, 3, 15), 100},
		{d(2029, 3, 14), 100},
		{d(2029, 3, 15), 47},
		{d(2031, 1, 1), 47},
	} {
		if got := MaxLifetimeDays(tc.issued); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.issued.Format("2006-01-02"), got, tc.want)
		}
	}
}

func TestTierStringsAndDescribe(t *testing.T) {
	want := map[Tier]string{
		TierWeak: "weak", TierUnknown: "unknown", TierClassicalEC: "non-cnsa-ecc",
		TierRSA2048: "rsa-2048", TierInterim: "interim", TierPostQuantum: "post-quantum",
	}
	for tier, s := range want {
		if tier.String() != s {
			t.Errorf("%d = %q, want %q", tier, tier.String(), s)
		}
	}
	if !(TierWeak < TierUnknown && TierUnknown < TierClassicalEC && TierClassicalEC < TierRSA2048 &&
		TierRSA2048 < TierInterim && TierInterim < TierPostQuantum) {
		t.Fatal("tier order changed; Weakest relies on it")
	}
	c := Analyze([][]byte{readDER(t, "ml-dsa-44.der")}, Options{})
	if got := c.Describe(); got != "leaf ML-DSA-44 (signed ML-DSA-44)" {
		t.Fatalf("Describe = %q", got)
	}
}
