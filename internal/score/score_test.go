package score

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

func chainOf(t *testing.T, key any, days int, notBefore time.Time) *certinfo.Chain {
	t.Helper()
	var pub, priv any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub, priv = &k.PublicKey, k
	case *rsa.PrivateKey:
		pub, priv = &k.PublicKey, k
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "s.test"},
		NotBefore: notBefore, NotAfter: notBefore.Add(time.Duration(days) * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return certinfo.Analyze([][]byte{der}, certinfo.Options{})
}

func ec(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func points(t *testing.T, f Facts) (total int, parts map[string]int, grade string) {
	t.Helper()
	s := Compute(f)
	parts = map[string]int{}
	sum := 0
	for _, p := range s.Parts {
		parts[p.Name] = p.Points
		sum += p.Points
		if p.Points > p.Max || p.Points < 0 {
			t.Errorf("%s: %d of %d", p.Name, p.Points, p.Max)
		}
	}
	if sum != s.Total || s.Max != 100 {
		t.Errorf("parts add up to %d, total %d, max %d", sum, s.Total, s.Max)
	}
	return s.Total, parts, s.Grade
}

// The reference points of the published rubric.
func TestBenchmarks(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	base := Facts{TLS13: true, Legacy: LegacyDisabled}

	t.Run("hybrid + RSA-2048 + 90 days = 90 (A)", func(t *testing.T) {
		f := base
		f.KexGroup, f.Chain = rawtls.GroupX25519MLKEM768, chainOf(t, rsa2048, 90, now)
		if total, _, g := points(t, f); total != 90 || g != "A" {
			t.Fatalf("%d %s", total, g)
		}
	})
	t.Run("x25519 + P-256 + 90 days = 33 (F)", func(t *testing.T) {
		f := base
		f.KexGroup, f.Chain = rawtls.GroupX25519, chainOf(t, ec(t, elliptic.P256()), 90, now)
		if total, _, g := points(t, f); total != 33 || g != "F" {
			t.Fatalf("%d %s", total, g)
		}
	})
	t.Run("hybrid + P-384 + 90 days = 96 (A), the best the public web allows", func(t *testing.T) {
		f := base
		f.KexGroup, f.Chain = rawtls.GroupSecp384r1MLKEM1024, chainOf(t, ec(t, elliptic.P384()), 90, now)
		s := Compute(f)
		if s.Total != 96 || s.Grade != "A" {
			t.Fatalf("%d %s", s.Total, s.Grade)
		}
		if !strings.Contains(strings.Join(s.Notes, " "), "A+ needs a post-quantum certificate chain") {
			t.Fatalf("notes %v", s.Notes)
		}
	})
	t.Run("post-quantum chain reaches 100 (A+)", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join("..", "certinfo", "testdata", "ml-dsa-65.der"))
		if err != nil {
			t.Fatal(err)
		}
		f := base
		f.KexGroup = rawtls.GroupX25519MLKEM768
		f.Chain = certinfo.Analyze([][]byte{b}, certinfo.Options{}) // 30-day certificate
		if total, parts, g := points(t, f); total != 100 || g != "A+" || parts["Certificate chain"] != 28 {
			t.Fatalf("%d %s %v", total, g, parts)
		}
	})
}

func TestKeyExchangeTable(t *testing.T) {
	for g, want := range map[uint16]int{
		rawtls.GroupX25519MLKEM768: 45, rawtls.GroupSecp256r1MLKEM768: 45, rawtls.GroupSecp384r1MLKEM1024: 45,
		rawtls.GroupMLKEM512: 45, rawtls.GroupMLKEM768: 45, rawtls.GroupMLKEM1024: 45,
		rawtls.GroupX25519Kyber768Draft00: 30,
		rawtls.GroupSecp384r1:             18, rawtls.GroupSecp521r1: 18,
		rawtls.GroupX25519: 0, rawtls.GroupSecp256r1: 0,
		0: 0, 0x1234: 0,
	} {
		if got, _ := kexPoints(g); got != want {
			t.Errorf("%s: %d, want %d", rawtls.GroupName(g), got, want)
		}
	}
}

func TestProtocolTable(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Facts
		want int
	}{
		{"1.3, legacy off", Facts{TLS13: true, Legacy: LegacyDisabled}, 15},
		{"1.3, legacy on", Facts{TLS13: true, Legacy: LegacyEnabled}, 5},
		{"1.3, legacy inconclusive: no deduction", Facts{TLS13: true, Legacy: LegacyInconclusive}, 15},
		{"1.2 ECDHE, legacy off", Facts{TLS12ECDHE: true, Legacy: LegacyDisabled}, 8},
		{"1.2 ECDHE, legacy on", Facts{TLS12ECDHE: true, Legacy: LegacyEnabled}, 0},
		{"nothing forward secret", Facts{}, 0},
	} {
		if got, _ := protocolPoints(tc.f); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestChainGates(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	k := ec(t, elliptic.P384())

	c := chainOf(t, k, 90, now)
	if p, _, valid := chainPoints(c); p != 24 || !valid {
		t.Fatalf("valid P-384: %d %v", p, valid)
	}
	if lp, _ := lifetimePoints(c, true); lp != 12 {
		t.Fatalf("lifetime %d", lp)
	}

	// Expired: no chain points, no lifetime points.
	old := chainOf(t, k, 30, time.Now().Add(-90*24*time.Hour))
	if p, d, valid := chainPoints(old); p != 0 || valid || !strings.Contains(d, "validity period") {
		t.Fatalf("expired: %d %v %q", p, valid, d)
	}
	if lp, _ := lifetimePoints(old, false); lp != 0 {
		t.Fatalf("expired lifetime %d", lp)
	}

	// Untrusted: only when trust was actually checked.
	c.TrustChecked, c.Trusted, c.TrustErr = true, false, "unknown authority"
	if p, _, valid := chainPoints(c); p != 0 || valid {
		t.Fatalf("untrusted: %d %v", p, valid)
	}
	c.TrustChecked = false
	if p, d, valid := chainPoints(c); p != 24 || !valid || !strings.Contains(d, "trust not verified") {
		t.Fatalf("unchecked trust: %d %v %q", p, valid, d)
	}

	if p, _, valid := chainPoints(nil); p != 0 || valid {
		t.Fatal("nil chain")
	}
}

func TestLifetimeBands(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	k := ec(t, elliptic.P384())
	for days, want := range map[int]int{47: 12, 100: 12, 101: 8, 200: 8, 201: 4, 398: 4, 400: 4, 401: 0, 825: 0} {
		if got, _ := lifetimePoints(chainOf(t, k, days, now), true); got != want {
			t.Errorf("%d days: %d, want %d", days, got, want)
		}
	}
}

func TestWeakCertificateGetsNothing(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	c := chainOf(t, k, 30, time.Now().Add(-time.Hour))
	p, d, valid := chainPoints(c)
	if p != 0 || valid || !strings.Contains(d, "RSA key of 1024 bits") {
		t.Fatalf("%d %v %q", p, valid, d)
	}
}

func TestGradeBoundaries(t *testing.T) {
	for total, want := range map[int]string{
		100: "A+", 97: "A+", 96: "A", 88: "A", 87: "A-", 82: "A-", 81: "B+", 75: "B+",
		74: "B", 65: "B", 64: "C", 50: "C", 49: "D", 35: "D", 34: "F", 0: "F",
	} {
		if got := Grade(total); got != want {
			t.Errorf("%d: %s, want %s", total, got, want)
		}
	}
}
