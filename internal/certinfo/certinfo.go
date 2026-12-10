// Package certinfo classifies a served certificate chain for the post-quantum
// migration: the key tier of every certificate, the weakest non-root link, the
// leaf lifetime and, on request, whether the chain verifies against the system
// roots.
//
// crypto/x509 parses certificates with algorithms it does not know (ML-DSA,
// SLH-DSA, Ed448) without an error and leaves the algorithm "unknown", so the
// public-key and signature OIDs are also read from the raw ASN.1.
package certinfo

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"
)

// Tier ranks a certificate key. A higher tier is stronger against a quantum
// attacker and against today's guidance; TierUnknown ranks above TierWeak
// because an unrecognised algorithm is not proven broken.
type Tier int

// Tiers, weakest first.
const (
	TierWeak        Tier = iota // RSA < 2048, SHA-1/MD5 signature, DSA
	TierUnknown                 // not recognised
	TierClassicalEC             // P-256, Ed25519, Ed448 ("non-cnsa-ecc")
	TierRSA2048                 // RSA 2048..3071
	TierInterim                 // P-384, P-521, RSA >= 3072
	TierPostQuantum             // ML-DSA, SLH-DSA
)

func (t Tier) String() string {
	switch t {
	case TierWeak:
		return "weak"
	case TierClassicalEC:
		return "non-cnsa-ecc"
	case TierRSA2048:
		return "rsa-2048"
	case TierInterim:
		return "interim"
	case TierPostQuantum:
		return "post-quantum"
	}
	return "unknown"
}

// Algorithm OIDs that crypto/x509 does not know.
var (
	oidEd448 = asn1.ObjectIdentifier{1, 3, 101, 113}

	// pqNames maps the NIST CSOR signature OIDs (2.16.840.1.101.3.4.3.x).
	pqNames = map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
		"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
		"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
		"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
		"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
		"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
		"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
		"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	}
)

// Cert is one classified certificate.
type Cert struct {
	Subject    string
	Issuer     string
	KeyAlg     string // RSA-2048, ECDSA-P-384, Ed25519, ML-DSA-65, ...
	SigAlg     string
	Tier       Tier
	WeakReason string // why Tier is TierWeak
	NotBefore  time.Time
	NotAfter   time.Time
	IsCA       bool
	SelfSigned bool // subject and issuer are identical
	Size       int  // DER bytes
	ParseErr   string

	// rawSubject and rawIssuer are the DER names, to match a certificate
	// with its issuer in the served chain.
	rawSubject, rawIssuer string
}

// pqSigNames are the signature algorithm names Parse gives post-quantum
// signatures.
var pqSigNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range pqNames {
		m[n] = true
	}
	return m
}()

// SigIsPQ reports whether the certificate's own signature (made by its
// issuer) is post-quantum.
func (c Cert) SigIsPQ() bool { return pqSigNames[c.SigAlg] }

// Days returns the validity period in whole days, rounded up.
func (c Cert) Days() int {
	d := c.NotAfter.Sub(c.NotBefore)
	if d <= 0 {
		return 0
	}
	const day = 24 * time.Hour
	return int((d + day - 1) / day)
}

// isRoot reports whether a certificate served after the leaf is a trust anchor.
func (c Cert) isRoot() bool { return c.IsCA && c.SelfSigned }

func dn(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	return n.String()
}

// Parse classifies one DER certificate. It never fails: a certificate that
// cannot be parsed is returned with ParseErr set and TierUnknown.
func Parse(der []byte) Cert {
	c := Cert{Size: len(der), Tier: TierUnknown}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		c.ParseErr = err.Error()
		fallbackParse(&c, der)
		return c
	}
	c.Subject, c.Issuer = dn(x.Subject), dn(x.Issuer)
	c.NotBefore, c.NotAfter = x.NotBefore, x.NotAfter
	c.IsCA = x.IsCA
	c.SelfSigned = bytes.Equal(x.RawSubject, x.RawIssuer)
	c.rawSubject, c.rawIssuer = string(x.RawSubject), string(x.RawIssuer)
	c.SigAlg = x.SignatureAlgorithm.String()

	tier := TierUnknown
	switch k := x.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		c.KeyAlg = fmt.Sprintf("RSA-%d", bits)
		switch {
		case bits < 2048:
			tier, c.WeakReason = TierWeak, fmt.Sprintf("RSA key of %d bits", bits)
		case bits < 3072:
			tier = TierRSA2048
		default:
			tier = TierInterim
		}
	case *ecdsa.PublicKey:
		c.KeyAlg = "ECDSA-" + k.Curve.Params().Name
		switch k.Curve {
		case elliptic.P224():
			tier, c.WeakReason = TierWeak, "ECDSA P-224 key (under 256 bits)"
		case elliptic.P256():
			tier = TierClassicalEC
		case elliptic.P384(), elliptic.P521():
			tier = TierInterim
		}
	case ed25519.PublicKey:
		c.KeyAlg, tier = "Ed25519", TierClassicalEC
	default:
		tier = classifyUnknownKey(&c, x)
	}

	if x.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		if oid := sigOID(der); oid != nil {
			c.SigAlg = sigName(oid)
		}
	}
	switch x.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		if tier > TierWeak {
			tier, c.WeakReason = TierWeak, "signed with "+c.SigAlg
		}
	}
	c.Tier = tier
	return c
}

// classifyUnknownKey names keys that crypto/x509 does not model.
func classifyUnknownKey(c *Cert, x *x509.Certificate) Tier {
	if x.PublicKeyAlgorithm == x509.DSA {
		c.KeyAlg, c.WeakReason = "DSA", "DSA key"
		return TierWeak
	}
	oid := spkiOID(x.RawSubjectPublicKeyInfo)
	return classifyOID(c, oid)
}

func classifyOID(c *Cert, oid asn1.ObjectIdentifier) Tier {
	switch {
	case oid == nil:
		c.KeyAlg = "unreadable public key"
		return TierUnknown
	case oid.Equal(oidEd448):
		c.KeyAlg = "Ed448"
		return TierClassicalEC
	}
	if name, ok := pqNames[oid.String()]; ok {
		c.KeyAlg = name
		return TierPostQuantum
	}
	c.KeyAlg = "OID " + oid.String()
	return TierUnknown
}

type algID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

func spkiOID(spki []byte) asn1.ObjectIdentifier {
	var s struct {
		Alg algID
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &s); err != nil {
		return nil
	}
	return s.Alg.Algorithm
}

func sigOID(der []byte) asn1.ObjectIdentifier {
	var o struct {
		TBS asn1.RawValue
		Alg algID
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &o); err != nil {
		return nil
	}
	return o.Alg.Algorithm
}

// fallbackParse reads what it can from a certificate that crypto/x509 refuses,
// using only the structure every X.509 certificate shares.
func fallbackParse(c *Cert, der []byte) {
	var o struct {
		TBS asn1.RawValue
		Alg algID
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &o); err != nil {
		return
	}
	var t struct {
		Version  int `asn1:"optional,explicit,default:0,tag:0"`
		Serial   asn1.RawValue
		SigAlg   algID
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter time.Time }
		Subject  asn1.RawValue
		SPKI     asn1.RawValue
	}
	if _, err := asn1.Unmarshal(o.TBS.FullBytes, &t); err != nil {
		return
	}
	c.NotBefore, c.NotAfter = t.Validity.NotBefore, t.Validity.NotAfter
	c.SelfSigned = bytes.Equal(t.Subject.FullBytes, t.Issuer.FullBytes)
	c.rawSubject, c.rawIssuer = string(t.Subject.FullBytes), string(t.Issuer.FullBytes)
	c.SigAlg = sigName(o.Alg.Algorithm)
	c.Tier = classifyOID(c, spkiOID(t.SPKI.FullBytes))
}

// sigName names a signature algorithm crypto/x509 does not know.
func sigName(oid asn1.ObjectIdentifier) string {
	if name, ok := pqNames[oid.String()]; ok {
		return name
	}
	if oid.Equal(oidEd448) {
		return "Ed448"
	}
	return "OID " + oid.String()
}

// Chain is the analysis of a served chain, leaf first.
type Chain struct {
	Certs []Cert
	// Weakest is the lowest tier among the leaf and the served intermediates.
	// A served trust anchor is ignored; a lone self-signed certificate counts as
	// the leaf. WeakestIndex points into Certs, -1 for an empty chain.
	Weakest      Tier
	WeakestIndex int
	// Expired is set when a non-root certificate is outside its validity period.
	Expired     bool
	ExpiredWhat string
	// ClassicalSigner is set when every rated key is post-quantum but a
	// certificate carries a classical signature from an issuer that is not
	// rated (the root, or a certificate that was not served). The chain then
	// still rests on a classical signature, so it is not post-quantum
	// authentication. It names the certificate and its signature algorithm.
	ClassicalSigner string
	// TrustChecked is false when no verification was requested or possible;
	// Trusted is meaningful only when it is true.
	TrustChecked bool
	Trusted      bool
	TrustErr     string
	// CustomRoots is set when the caller supplied Roots (the system roots plus
	// an extra CA bundle) instead of relying on the system roots alone.
	// SystemTrusted reports whether the chain verifies against the system roots
	// alone, which is what "publicly trusted" means; without CustomRoots it
	// equals Trusted.
	CustomRoots   bool
	SystemTrusted bool
	// HostnameChecked is set when Options.DNSName was given and the leaf could
	// be parsed. HostnameErr is empty when the leaf covers Hostname. The name
	// check is kept apart from Trusted: a chain can be trusted for another name.
	Hostname        string
	HostnameChecked bool
	HostnameErr     string
	// MissingIssuer is set when the leaf's issuer certificate was not served
	// and the leaf is not self-signed: the chain is incomplete as sent, which
	// is a common reason for a failed verification.
	MissingIssuer bool
}

// PostQuantum reports whether the served chain is post-quantum end to end:
// every non-root key, and the signature on the topmost served certificate.
func (c *Chain) PostQuantum() bool {
	return c.WeakestIndex >= 0 && c.Weakest == TierPostQuantum && c.ClassicalSigner == ""
}

// Leaf returns the first certificate, or nil.
func (c *Chain) Leaf() *Cert {
	if len(c.Certs) == 0 {
		return nil
	}
	return &c.Certs[0]
}

// Options controls Analyze.
type Options struct {
	Now time.Time // default time.Now()
	// Verify checks the chain against Roots. With Roots nil the system roots are
	// used; when those cannot be loaded the chain is left unchecked.
	Verify bool
	Roots  *x509.CertPool
	// DNSName, when set, is checked against the leaf's subject alternative
	// names. The result goes to Chain.HostnameErr and does not affect Trusted.
	DNSName string
}

// Analyze classifies a chain of DER certificates, leaf first.
func Analyze(chain [][]byte, o Options) *Chain {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	c := &Chain{Weakest: TierUnknown, WeakestIndex: -1}
	for _, der := range chain {
		c.Certs = append(c.Certs, Parse(der))
	}
	best := TierPostQuantum + 1
	for i, cert := range c.Certs {
		if i > 0 && cert.isRoot() {
			continue
		}
		if cert.Tier < best {
			best, c.WeakestIndex = cert.Tier, i
		}
		if !c.Expired && !cert.NotAfter.IsZero() && (o.Now.After(cert.NotAfter) || o.Now.Before(cert.NotBefore)) {
			c.Expired = true
			state := "expired"
			if o.Now.Before(cert.NotBefore) {
				state = "not yet valid"
			}
			c.ExpiredWhat = fmt.Sprintf("%s is %s", cert.Subject, state)
		}
	}
	if c.WeakestIndex >= 0 {
		c.Weakest = best
	}
	if c.Weakest == TierPostQuantum {
		for i, cert := range c.Certs {
			if i > 0 && cert.isRoot() {
				continue
			}
			if !cert.SigIsPQ() && cert.SigAlg != "" {
				c.ClassicalSigner = fmt.Sprintf("%s carries a classical %s signature from its issuer, which is not rated here "+
					"(a root, or a certificate that was not served)", cert.Subject, cert.SigAlg)
				break
			}
		}
	}
	if leaf := c.Leaf(); leaf != nil && !leaf.SelfSigned && leaf.rawIssuer != "" {
		c.MissingIssuer = true
		for _, cert := range c.Certs[1:] {
			if cert.rawSubject == leaf.rawIssuer {
				c.MissingIssuer = false
				break
			}
		}
	}
	if o.Verify && len(chain) > 0 {
		c.TrustChecked, c.Trusted, c.TrustErr = verify(chain, o)
		c.SystemTrusted = c.Trusted
		if o.Roots != nil {
			c.CustomRoots = true
			if c.Trusted {
				sys := o
				sys.Roots = nil
				_, c.SystemTrusted, _ = verify(chain, sys)
			}
		}
	}
	if o.DNSName != "" && len(chain) > 0 {
		if leaf, err := x509.ParseCertificate(chain[0]); err == nil {
			c.Hostname, c.HostnameChecked = o.DNSName, true
			if err := leaf.VerifyHostname(o.DNSName); err != nil {
				c.HostnameErr = clip(err.Error())
			}
		}
	}
	return c
}

func clip(s string) string {
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

func verify(chain [][]byte, o Options) (checked, trusted bool, errText string) {
	parsed := make([]*x509.Certificate, 0, len(chain))
	for _, der := range chain {
		x, err := x509.ParseCertificate(der)
		if err != nil {
			return false, false, "chain not verifiable: " + err.Error()
		}
		if x.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm || x.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			return false, false, "chain uses an algorithm crypto/x509 cannot verify (post-quantum or Ed448)"
		}
		parsed = append(parsed, x)
	}
	roots := o.Roots
	if roots == nil {
		var err error
		if roots, err = x509.SystemCertPool(); err != nil {
			return false, false, "system roots unavailable: " + err.Error()
		}
	}
	inter := x509.NewCertPool()
	for _, x := range parsed[1:] {
		inter.AddCert(x)
	}
	_, err := parsed[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: o.Now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return true, false, clip(err.Error())
	}
	return true, true, ""
}

// CA/Browser Forum Baseline Requirements: the maximum validity of a publicly
// trusted TLS certificate shrinks in steps (ballot SC-081v3).
var (
	limit200 = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	limit100 = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	limit47  = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

// MaxLifetimeDays returns the longest validity, in days, the Baseline
// Requirements allow for a publicly trusted certificate issued at the given time.
func MaxLifetimeDays(issued time.Time) int {
	switch {
	case !issued.Before(limit47):
		return 47
	case !issued.Before(limit100):
		return 100
	case !issued.Before(limit200):
		return 200
	}
	return 398
}

// Describe renders a chain on one line with each certificate's key and the
// algorithm its issuer signed it with, e.g. "leaf ECDSA-P-256 (signed
// ECDSA-SHA384), intermediate ECDSA-P-384 (signed SHA256-RSA)". The signature
// of the topmost certificate shows the family of the root's key even though
// the root is not served.
func (c *Chain) Describe() string {
	parts := make([]string, 0, len(c.Certs))
	for i, cert := range c.Certs {
		role := "intermediate"
		switch {
		case i == 0:
			role = "leaf"
		case cert.isRoot():
			role = "root (served)"
		}
		p := fmt.Sprintf("%s %s", role, cert.KeyAlg)
		if cert.SigAlg != "" {
			p += " (signed " + cert.SigAlg + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}
