// Package tlsprobe tests which post-quantum hybrid key-exchange groups a TLS
// server accepts. Every group is probed in its own TLS 1.3 handshake that
// offers only that group, after a classical control handshake, so results are
// isolated. "rejected", "unknown" and "unreachable" are kept separate: a group
// is only reported missing when the server answers with a TLS alert.
package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

type group struct {
	id    string
	name  string
	curve tls.CurveID
}

// Hybrids are the post-quantum hybrid groups probed individually.
var Hybrids = []group{
	{"TLS-KEX-X25519MLKEM768", "X25519MLKEM768", tls.X25519MLKEM768},
	{"TLS-KEX-SECP256R1MLKEM768", "SecP256r1MLKEM768", tls.SecP256r1MLKEM768},
	{"TLS-KEX-SECP384R1MLKEM1024", "SecP384r1MLKEM1024", tls.SecP384r1MLKEM1024},
}

const fixText = "Upgrade the TLS stack or front it with one that supports hybrid key exchange: " +
	"OpenSSL >= 3.5, Go >= 1.24, rustls >= 0.23.27, BoringSSL/AWS-LC, Caddy >= 2.10, " +
	"NGINX built with OpenSSL 3.5+, or a CDN with X25519MLKEM768."

var curveNames = map[tls.CurveID]string{
	tls.X25519:             "X25519",
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
}

// CurveName returns a readable name for a negotiated group.
func CurveName(c tls.CurveID) string {
	if n, ok := curveNames[c]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", uint16(c))
}

// IsHybrid reports whether c is a post-quantum hybrid group.
func IsHybrid(c tls.CurveID) bool {
	for _, g := range Hybrids {
		if g.curve == c {
			return true
		}
	}
	return false
}

type outcome struct {
	state *tls.ConnectionState
	err   error
	// certReq is set when the server sent a CertificateRequest (mutual TLS);
	// pqprobe answered it with no certificate. certReqVersion is the version
	// the server had selected by then: a TLS 1.2 server that aborts after it
	// asked for a certificate has still accepted TLS 1.2 and the suite.
	certReq        bool
	certReqVersion uint16
}

// acceptedBeforeCertCheck reports whether a pre-TLS-1.3 handshake failed only
// after the server selected TLS 1.0–1.2 and asked for a client certificate,
// which pqprobe does not have (OpenVPN servers and other mutual-TLS services).
func (oc outcome) acceptedBeforeCertCheck() bool {
	return oc.state == nil && oc.certReq && oc.certReqVersion >= tls.VersionTLS10 && oc.certReqVersion <= tls.VersionTLS12
}

func handshake(ctx context.Context, o Options, curves []tls.CurveID, minV, maxV uint16) outcome {
	return handshakeSuites(ctx, o, curves, minV, maxV, nil)
}

// rsaKexSuites are the TLS 1.2 suites that use static RSA key exchange (no forward secrecy).
var rsaKexSuites = []uint16{
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

func handshakeSuites(ctx context.Context, o Options, curves []tls.CurveID, minV, maxV uint16, suites []uint16) outcome {
	var oc outcome
	retrying(ctx, o, func() error {
		oc = handshakeOnce(ctx, o, curves, minV, maxV, suites)
		return oc.err
	})
	return oc
}

func handshakeOnce(ctx context.Context, o Options, curves []tls.CurveID, minV, maxV uint16, suites []uint16) outcome {
	release, err := o.acquire(ctx)
	if err != nil {
		return outcome{err: err}
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	conn, err := o.Dialer.DialContext(ctx, "tcp", o.addr())
	if err != nil {
		return outcome{err: err}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	certReq, certReqVersion := false, uint16(0)
	cfg := &tls.Config{
		ServerName:       o.sni(),
		MinVersion:       minV,
		MaxVersion:       maxV,
		CurvePreferences: curves,
		CipherSuites:     suites,
		// Probing key exchange support, not authenticating the server.
		InsecureSkipVerify: true, //nolint:gosec
		// Note a CertificateRequest and answer it with no certificate, which is
		// what crypto/tls sends without this callback. It runs inside
		// HandshakeContext, on this goroutine.
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			certReq, certReqVersion = true, cri.Version
			return &tls.Certificate{}, nil
		},
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return outcome{err: err, certReq: certReq, certReqVersion: certReqVersion}
	}
	st := tc.ConnectionState()
	return outcome{state: &st, certReq: certReq, certReqVersion: certReqVersion}
}

// rejectAlerts are the TLS alerts a server sends for an unsupported group:
// handshake_failure, illegal_parameter and insufficient_security. crypto/tls
// only types alerts for QUIC (tls.AlertError); over TCP a received alert is a
// *net.OpError with an unexported type, so the stable text is matched.
var rejectAlerts = []string{
	"remote error: tls: handshake failure",
	"remote error: tls: illegal parameter",
	"remote error: tls: insufficient security",
}

// rejected reports whether err is a TLS alert that means "I do not support this".
func rejected(err error) bool {
	if err == nil {
		return false
	}
	var ae tls.AlertError
	if errors.As(err, &ae) {
		return ae == 40 || ae == 47 || ae == 71
	}
	msg := err.Error()
	for _, a := range rejectAlerts {
		if strings.Contains(msg, a) {
			return true
		}
	}
	return false
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// negotiated classifies the group a default client ends up with. accepted
// names the hybrid groups the server accepted in isolation. The default client
// offers X25519MLKEM768 and X25519, as browsers and Go do.
func negotiated(neg outcome, accepted []string) (check.Result, bool) {
	res := check.Result{ID: "TLS-KEX-NEGOTIATED", Title: "Group negotiated with a default client (hybrid preferred)", Raw: errText(neg.err)}
	if neg.state == nil {
		res.Status, res.Detail = check.Unknown, "handshake failed"
		return res, false
	}
	name := CurveName(neg.state.CurveID)
	hybrid := IsHybrid(neg.state.CurveID)
	switch {
	case hybrid:
		res.Status, res.Detail = check.Pass, name
	case slices.Contains(accepted, "X25519MLKEM768"):
		res.Status, res.Detail = check.Warn, name+" (server prefers classical although it supports a hybrid group)"
	case len(accepted) > 0:
		// Windows (Schannel) servers can enable the NIST-curve hybrids without
		// X25519MLKEM768: clients that offer those get a hybrid, this one does not.
		res.Status, res.Detail = check.Warn, name+" (the server accepts "+strings.Join(accepted, ", ")+
			" but not X25519MLKEM768, the hybrid this client offers like browsers and Go do; a client that offers "+
			accepted[0]+" gets a hybrid key exchange)"
	default:
		res.Status, res.Detail = check.Info, name
	}
	return res, hybrid
}

// decidePosture folds the individual results into one posture. A posture is
// classical only when the server demonstrably answered without a hybrid group;
// anything inconclusive stays unknown.
func decidePosture(anyPass, negHybrid, negFailed, tls12Only, tls13Seen, anyUnknown bool) check.Posture {
	switch {
	case anyPass && (negHybrid || negFailed):
		return check.PosturePQ
	case anyPass:
		return check.PosturePartial
	case tls12Only, tls13Seen && !anyUnknown:
		return check.PostureClassical
	default:
		return check.PostureUnknown
	}
}

func ctrlDetail(c outcome) string {
	if c.state == nil {
		return ""
	}
	return fmt.Sprintf(" (cipher %s)", tls.CipherSuiteName(c.state.CipherSuite))
}

func certInfo(st *tls.ConnectionState) check.Result {
	return certInfoCerts(st.PeerCertificates)
}

// TLS12OnlyDetail is the TLS-13 detail for a server that completed TLS 1.2
// and no TLS 1.3 handshake. The CBOM writer reads it.
const TLS12OnlyDetail = "server negotiated TLS 1.2 only; hybrid key exchange needs TLS 1.3"

// LeafKeyPrefix starts a TLS-CERT detail when the server presented a leaf
// certificate. The CBOM writer reads it.
const LeafKeyPrefix = "leaf key "

// parseServed parses a served chain as raw DER, for when only the raw engine
// completed a handshake. The leaf must parse, since the checks treat the
// first certificate as the leaf; a later certificate that does not parse is
// left out.
func parseServed(der [][]byte) []*x509.Certificate {
	if len(der) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil
	}
	out := []*x509.Certificate{leaf}
	for _, raw := range der[1:] {
		if c, err := x509.ParseCertificate(raw); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// tlsFacts gathers the structured facts of a report: the cipher suite of a
// completed crypto/tls handshake and the served leaf. It returns nil when
// there is neither.
func tlsFacts(st *tls.ConnectionState, leaf *x509.Certificate) *check.TLSFacts {
	f := &check.TLSFacts{}
	if st != nil && st.CipherSuite != 0 {
		f.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
		f.CipherSuiteID = fmt.Sprintf("0x%04x", st.CipherSuite)
	}
	if leaf != nil {
		f.Leaf = leafFacts(leaf)
	}
	if f.CipherSuite == "" && f.Leaf == nil {
		return nil
	}
	return f
}

// leafFacts describes a leaf certificate, naming algorithms as certinfo does.
func leafFacts(leaf *x509.Certificate) *check.Leaf {
	p := certinfo.Parse(leaf.Raw)
	l := &check.Leaf{
		// Full distinguished names (RFC 2253 order), not certinfo's short
		// display names: CycloneDX subjectName and issuerName are DNs.
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339), NotAfter: leaf.NotAfter.UTC().Format(time.RFC3339),
		KeyAlg: p.KeyAlg, SigAlg: p.SigAlg,
	}
	if leaf.SerialNumber != nil {
		b := leaf.SerialNumber.Bytes()
		parts := make([]string, len(b))
		for i, x := range b {
			parts[i] = fmt.Sprintf("%02X", x)
		}
		l.Serial = strings.Join(parts, ":")
	}
	sum := sha256.Sum256(leaf.Raw)
	l.SHA256 = hex.EncodeToString(sum[:])
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	l.SPKISHA256 = hex.EncodeToString(spki[:])
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		l.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		l.KeyBits = k.Curve.Params().BitSize
	}
	return l
}

// certInfoCerts describes the leaf of a served chain.
func certInfoCerts(chain []*x509.Certificate) check.Result {
	res := check.Result{ID: "TLS-CERT", Title: "Server certificate (informational)", Status: check.Info}
	if len(chain) == 0 {
		res.Detail = "no certificate presented"
		return res
	}
	// The chain comes from a completed handshake (crypto/tls or the raw engine).
	res.Evidence = check.EvidenceHandshake
	leaf := chain[0]
	total := 0
	for _, c := range chain {
		total += len(c.Raw)
	}
	// certinfo names keys and signatures the way TLS-CERT-CHAIN does, including
	// the ones crypto/x509 names only in part (ML-DSA, without the parameter
	// set) or not at all (SLH-DSA, Ed448).
	p := certinfo.Parse(leaf.Raw)
	kt, sig := p.KeyAlg, p.SigAlg
	if kt == "" {
		kt = leaf.PublicKeyAlgorithm.String()
	}
	if sig == "" {
		sig = leaf.SignatureAlgorithm.String()
	}
	rsaUnder3072 := false
	if k, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
		rsaUnder3072 = k.N.BitLen() < 3072
	}
	res.Detail = fmt.Sprintf(LeafKeyPrefix+"%s, signature %s, chain %d certs / %d bytes",
		kt, sig, len(chain), total)
	if p.Tier != certinfo.TierPostQuantum {
		res.Detail += "; PQ certificates are not deployed in browsers yet"
	}
	if strings.Contains(kt, "P-256") || kt == "Ed25519" || kt == "Ed448" {
		res.Detail += "; 256-bit curve and EdDSA keys are inventory items in the NSA advisory of 2026-12-02 (P-384 or RSA-3072+ are the interim keys it names)"
		res.Fix = "Request an ECDSA P-384 (or RSA 3072+) certificate; with ACME the key type of the CSR decides, and Let's Encrypt issues both P-256 and P-384 end-entity certificates."
	} else if rsaUnder3072 {
		res.Detail += "; RSA keys under 3072 bits are outside CNSA guidance (P-384 or RSA-3072+ are the interim keys it names)"
		res.Fix = "Request an ECDSA P-384 or RSA 3072+ certificate where CNSA alignment matters."
	}
	return res
}

// nsaAlignment reports whether an accepted hybrid keeps both its classical and
// its PQ part inside the NSA 2026-12-02 advisory's approved list (P-384 or
// P-521 curves, ML-KEM-1024). The advisory is aimed at national security
// systems and its technical basis is undisclosed, so this is advisory only:
// never warn or fail, and it never changes the posture. A hybrid stays secure
// as long as either of its two parts holds.
func nsaAlignment(cnsa, anyPass bool) check.Result {
	res := check.Result{ID: "TLS-NSA-LIST", Title: "Hybrid group inside the NSA 2026-12-02 curve guidance (advisory)"}
	switch {
	case cnsa:
		res.Status = check.Pass
		res.Detail = "SecP384r1MLKEM1024 accepted: P-384 + ML-KEM-1024"
	case anyPass:
		res.Status = check.Info
		res.Detail = "only hybrids with a 256-bit curve part were accepted (X25519MLKEM768 / SecP256r1MLKEM768); the advisory tells operators to inventory 256-bit curves. " +
			"The hybrid still holds if ML-KEM holds; SecP384r1MLKEM1024 would remove the 256-bit-curve dependency"
		res.Fix = "Also enable SecP384r1MLKEM1024 (P-384 + ML-KEM-1024) where the TLS library supports it, and keep X25519MLKEM768 for browsers."
	default:
		res.Status = check.Info
		res.Detail = "not applicable: no hybrid group was accepted"
		res.Evidence = check.EvidenceDerived
	}
	return res
}

// refusedTLS12 reports whether err means the server refuses TLS 1.2 itself.
func refusedTLS12(err error) bool {
	return rejected(err) || (err != nil && strings.Contains(err.Error(), "protocol version not supported"))
}

// tls12Results reports TLS 1.2 acceptance and static-RSA key exchange.
// Neither changes the key-exchange posture, which describes what modern
// (TLS 1.3 hybrid) clients get; they describe exposure of legacy clients.
func tls12Results(t12, rsa outcome, tls13ok bool, oldMax uint16) []check.Result {
	var out []check.Result
	t12ok := t12.state != nil || t12.acceptedBeforeCertCheck()
	if tls13ok && t12ok {
		r := check.Result{ID: "TLS-12-ACCEPTED", Title: "TLS 1.2 accepted (classical key exchange only)", Status: check.Info,
			Detail: "TLS 1.2 has no standardized PQ key exchange, so clients that only speak it get classical key exchange; TLS 1.3 downgrade protection keeps TLS 1.3 clients off it"}
		if t12.state == nil {
			r.Detail += " (the server selected TLS 1.2 and then asked for a client certificate, which pqprobe does not present)"
			r.Evidence = check.EvidenceServerHello
		}
		out = append(out, r)
	}
	res := check.Result{ID: "TLS-12-RSA-KEX", Title: "Static RSA key exchange (no forward secrecy)", Raw: errText(rsa.err)}
	switch {
	case rsa.state != nil || rsa.acceptedBeforeCertCheck():
		res.Status = check.Warn
		res.Detail = "server accepted a TLS_RSA_* suite: the session key is encrypted to the server's long-term RSA key, so recorded traffic is exposed if that key is ever recovered"
		res.Fix = "Remove TLS_RSA_* cipher suites and keep only ECDHE suites for TLS 1.2."
		res.Evidence = check.EvidenceHandshake
		if rsa.state == nil {
			res.Detail += " (the server selected it and then asked for a client certificate, which pqprobe does not present)"
			res.Evidence = check.EvidenceServerHello
		}
	case t12ok && rejected(rsa.err):
		res.Status, res.Detail, res.Evidence = check.Pass, "TLS 1.2 is accepted but TLS_RSA_* suites are refused", check.EvidenceAlert
	case !t12ok && oldMax != 0 && oldMax < tls.VersionTLS12:
		res.Status, res.Evidence = check.Info, check.EvidenceServerHello
		res.Detail = "TLS 1.2 is not accepted (the server's highest version is " + rawtls.VersionName(oldMax) +
			"); this check covers TLS 1.2, and the older handshake the server answers is classical and may use static RSA (see TLS-10-ACCEPTED)"
	case !t12ok && refusedTLS12(t12.err):
		res.Status, res.Detail, res.Evidence = check.Pass, "TLS 1.2 is not accepted, so static RSA key exchange is impossible", check.EvidenceAlert
	default:
		res.Status, res.Detail = check.Unknown, "inconclusive (timeout, reset or unreachable); not counted as absent"
	}
	return append(out, res)
}

// ChromeP256Date is when Chrome intends to stop trusting ECDSA P-256 CA keys
// (Google Chrome security blog, 2026-12-03, an announced intent), when Apple
// blocks every CA certificate in its root program that has a P-256 key (Apple
// Root Program Policy v2.1, section 1.7.1, published 2026-12-10), and when
// Microsoft Edge and WebView2 plan to stop trusting site certificates that
// chain to a P-256 CA key (Microsoft Edge blog, 2026-12-04).
const ChromeP256Date = "2027-03-15"

// WindowsP256RootDate is when Windows removes trust in ECDSA P-256 root
// certificates (Microsoft Trusted Root Program, announced 2026-12-04).
const WindowsP256RootDate = "2027-02-23"

// Apple Root Program Policy v2.1 section 1.7.1: from 2026-12-10 a CA must not
// sign a subordinate CA certificate that has a P-256 key, and from 2027-01-15
// a P-256 key must not sign a subscriber certificate or precertificate.
const (
	AppleP256SubCADate      = "2026-12-10"
	AppleP256SubscriberDate = "2027-01-15"
)

var (
	appleP256SubCACutoff      = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	appleP256SubscriberCutoff = time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
)

func isP256(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}

func certName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	return c.Subject.String()
}

// issuerOf finds the served certificate that issued c, by name and key ID.
func issuerOf(c *x509.Certificate, chain []*x509.Certificate) *x509.Certificate {
	for _, p := range chain {
		if p == c || !bytes.Equal(p.RawSubject, c.RawIssuer) {
			continue
		}
		if len(c.AuthorityKeyId) > 0 && len(p.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, p.SubjectKeyId) {
			continue
		}
		return p
	}
	return nil
}

// chainP256 flags CA certificates in the chain whose key is ECDSA P-256,
// and the two Apple v2.1 rules a served chain can show broken: a P-256 CA
// certificate signed on or after AppleP256SubCADate, and a leaf signed by a
// P-256 key on or after AppleP256SubscriberDate. Certificate dates are the
// NotBefore the CA wrote, which stands in for the signing date. Roots are
// normally not served; anchor is the root the chain verifies to in the trust
// store (see trustAnchor), or nil. It is advisory and never changes the posture.
func chainP256(st *tls.ConnectionState, anchor *x509.Certificate) check.Result {
	return chainP256Anchor(st.PeerCertificates, anchor)
}

// p256Title names the dates the check is about.
const p256Title = "ECDSA P-256 CA keys in the chain (Windows drops P-256 roots " + WindowsP256RootDate +
	"; Apple, Chrome and Edge distrust P-256 CA keys " + ChromeP256Date + ")"

// chainP256Anchor is chainP256 for a parsed chain and the root it verifies to.
func chainP256Anchor(chain []*x509.Certificate, anchor *x509.Certificate) check.Result {
	res := check.Result{ID: "TLS-CHAIN-P256-CA", Title: p256Title}
	var hits, violations []string
	cas := 0
	rootP256 := false
	for i, c := range chain {
		if i == 0 || !c.IsCA {
			continue
		}
		cas++
		if !isP256(c) {
			continue
		}
		hits = append(hits, certName(c))
		selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer)
		rootP256 = rootP256 || selfSigned
		if !selfSigned && !c.NotBefore.Before(appleP256SubCACutoff) {
			violations = append(violations, fmt.Sprintf("the P-256 subordinate CA %s was signed on %s, after Apple's %s ban on signing P-256 subordinate CAs",
				certName(c), c.NotBefore.UTC().Format("2006-01-02"), AppleP256SubCADate))
		}
	}
	if anchor != nil && isP256(anchor) {
		hits = append(hits, certName(anchor)+" (the root, from the trust store)")
		rootP256 = true
	}
	if len(chain) > 1 {
		if iss := issuerOf(chain[0], chain); iss != nil && isP256(iss) && !chain[0].NotBefore.Before(appleP256SubscriberCutoff) {
			violations = append(violations, fmt.Sprintf("the leaf was signed on %s by the P-256 key of %s, after Apple's %s ban on P-256 keys signing subscriber certificates",
				chain[0].NotBefore.UTC().Format("2006-01-02"), certName(iss), AppleP256SubscriberDate))
		}
	}
	switch {
	case len(hits) > 0:
		res.Status = check.Warn
		res.Detail = "CA certificate(s) with an ECDSA P-256 key: " + strings.Join(hits, "; ") +
			". Apple blocks P-256 CA certificates on " + ChromeP256Date + " (Root Program Policy v2.1), Chrome intends to stop trusting P-256 CA keys the same day, " +
			"and Edge and WebView2 plan to stop trusting chains with a P-256 CA key by then"
		if rootP256 {
			res.Detail += "; Windows removes trust in P-256 root certificates on " + WindowsP256RootDate
		}
		if len(violations) > 0 {
			res.Detail += "; Apple policy violation: " + strings.Join(violations, "; ")
		}
		res.Fix = "Get a certificate from a chain without ECDSA P-256 CA keys, the root included (P-384 or RSA 3072+), before " + ChromeP256Date +
			" (" + WindowsP256RootDate + " for a P-256 root on Windows); from " + AppleP256SubscriberDate +
			" a P-256 CA may no longer sign subscriber certificates under Apple's policy. A private PKI is outside the browser root programs, " +
			"but the same keys fall under CNSA 1.0 and NIST IR 8547."
	case cas == 0 && anchor == nil:
		res.Status = check.Info
		res.Detail = "no CA certificates were served (leaf only, or self-signed) and the chain does not verify to a root in the trust store; the issuing chain cannot be inspected"
	case anchor != nil:
		res.Status = check.Info
		res.Detail = "no CA key in the chain uses P-256, the root (" + certName(anchor) + ", from the trust store) included"
	default:
		res.Status = check.Info
		res.Detail = "no served CA certificate uses P-256; the root was not sent and the chain does not verify to the trust store, so the root cannot be checked from here"
	}
	return res
}

// trustAnchor returns the root a served chain verifies to: from roots, or the
// system trust store when roots is nil. It is nil when a served certificate is
// already a root (chainP256 reads it from the chain), when the chain does not
// verify, or when its verified paths end at different roots (a cross-signed
// chain: which root a client uses then depends on the client).
func trustAnchor(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) *x509.Certificate {
	if len(chain) == 0 {
		return nil
	}
	for _, c := range chain[1:] {
		if c.IsCA && bytes.Equal(c.RawSubject, c.RawIssuer) {
			return nil
		}
	}
	if roots == nil {
		var err error
		if roots, err = x509.SystemCertPool(); err != nil {
			return nil
		}
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	paths, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(paths) == 0 {
		return nil
	}
	var anchor *x509.Certificate
	for _, p := range paths {
		root := p[len(p)-1]
		if anchor != nil && !anchor.Equal(root) {
			return nil
		}
		anchor = root
	}
	if anchor.Equal(chain[0]) {
		return nil
	}
	return anchor
}

// Control probes a known hybrid-capable endpoint. A failing control means the
// local network blocks or rewrites TLS, so negative results elsewhere are
// unreliable.
func Control(ctx context.Context, d dial.ContextDialer, host string, timeout time.Duration) error {
	oc := handshake(ctx, Options{Host: host, Port: 443, Timeout: timeout, Dialer: d},
		[]tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
	if oc.err != nil {
		return oc.err
	}
	if oc.state.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("control negotiated %s", CurveName(oc.state.CurveID))
	}
	return nil
}

// ApplyControlFailure downgrades negative TLS findings to unknown because the
// control endpoint could not be reached with a hybrid group. Negative means
// anything concluded from a refusal or from silence: failed hybrid groups, a
// refused hello without a key share, a dropped large ClientHello, a refused
// legacy version (a TLS-inspecting proxy can refuse on the server's behalf), and
// the mode, fallback and --require verdicts that rest on a refusal.
func ApplyControlFailure(r *check.Report, cause error) {
	demote := func(res *check.Result) {
		res.Detail = "control endpoint failed; local network may block or intercept TLS (was: " + res.Detail + ")"
		res.Status, res.Evidence, res.Fix = check.Unknown, "", ""
	}
	for i := range r.Results {
		res := &r.Results[i]
		switch {
		case res.Status == check.Fail && strings.HasPrefix(res.ID, "TLS-KEX-"):
			demote(res)
		case res.Status == check.Fail && res.ID == starttlsID:
			// A network that interferes with TLS may also strip the capability.
			demote(res)
		case res.Status == check.Warn && (res.ID == "TLS-HRR-FORCED" || res.ID == "TLS-LARGE-CH" || res.ID == "TLS-SPLIT-CH"):
			demote(res)
		case res.Status == check.Pass && (res.ID == "TLS-10-ACCEPTED" || res.ID == "TLS-11-ACCEPTED" || res.ID == "TLS-SSL3-ACCEPTED"):
			demote(res)
		case res.Status == check.Pass && (res.ID == "TLS-12-RSA-KEX" || res.ID == "TLS-3DES") && res.Evidence == check.EvidenceAlert:
			demote(res)
		}
	}
	if r.Posture == check.PostureClassical {
		r.Posture = check.PostureUnknown
	}
	if relyOnRefusal(r.Mode) || r.Fallback == check.FallbackRefused {
		r.Mode, r.Fallback = check.ModeUnknown, check.FallbackUnknown
		for i := range r.Results {
			res := &r.Results[i]
			switch res.ID {
			case "TLS-MODE":
				res.Detail = "unknown: the mode rested on a refusal and the control endpoint failed; local network may block or intercept TLS (was: " + res.Detail + ")"
				res.Evidence = ""
			case "TLS-REQUIRE":
				if res.Status != check.Unknown {
					demote(res)
				}
			}
		}
	}
	r.Note("control: every control endpoint failed (" + cause.Error() + "), so the local network may block or intercept hybrid TLS: " +
		"negative results are marked unknown. Name other endpoints with --control-host, or skip the check with --no-control.")
}

var selectedVersion = regexp.MustCompile(`server selected unsupported protocol version ([0-9a-fA-F]+)`)

// selectedOldVersion reads the version a server picked below what crypto/tls
// offered, from its "server selected unsupported protocol version" error: a
// ServerHello for SSL 3.0, TLS 1.0 or TLS 1.1 in answer to a newer hello.
func selectedOldVersion(err error) (uint16, bool) {
	if err == nil {
		return 0, false
	}
	m := selectedVersion.FindStringSubmatch(err.Error())
	if m == nil {
		return 0, false
	}
	v, perr := strconv.ParseUint(m[1], 16, 16)
	if perr != nil || v < uint64(rawtls.VersionSSL30) || v >= tls.VersionTLS12 {
		return 0, false
	}
	return uint16(v), true
}

// highestOld is the server's highest version when it is shown to be below
// TLS 1.3, else 0: TLS 1.2 when a TLS 1.2 handshake completed and no TLS 1.3
// one did, or the older version a ServerHello named in answer to a newer
// hello (a crypto/tls client offering TLS 1.2 or later, or the TLS 1.1 probe
// answered with TLS 1.0 or SSL 3.0).
func highestOld(tls13Seen bool, t12 outcome, errs []error, v11 legacyOutcome, v11Ran bool) uint16 {
	switch {
	case tls13Seen:
		return 0
	case t12.state != nil:
		return tls.VersionTLS12
	}
	for _, err := range errs {
		if v, ok := selectedOldVersion(err); ok {
			return v
		}
	}
	if v11Ran && v11.out != nil && !v11.out.Accepted && v11.out.ServerVersion >= rawtls.VersionSSL30 && v11.out.ServerVersion < rawtls.VersionTLS11 {
		return v11.out.ServerVersion
	}
	return 0
}
