// Package tlsprobe tests which post-quantum hybrid key-exchange groups a TLS
// server accepts. Every group is probed in its own TLS 1.3 handshake that
// offers only that group, after a classical control handshake, so results are
// isolated. "rejected", "unknown" and "unreachable" are kept separate: a group
// is only reported missing when the server answers with a TLS alert.
package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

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
	// pqprobe answered it with no certificate.
	certReq bool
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
	certReq := false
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
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			certReq = true
			return &tls.Certificate{}, nil
		},
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return outcome{err: err, certReq: certReq}
	}
	st := tc.ConnectionState()
	return outcome{state: &st, certReq: certReq}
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

// negotiated classifies the group a default client ends up with. anyPass says
// whether at least one hybrid group was accepted in isolation.
func negotiated(neg outcome, anyPass bool) (check.Result, bool) {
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
	case anyPass:
		res.Status, res.Detail = check.Warn, name+" (server prefers classical although it supports a hybrid group)"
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
	res := check.Result{ID: "TLS-CERT", Title: "Server certificate (informational)", Status: check.Info}
	if len(st.PeerCertificates) == 0 {
		res.Detail = "no certificate presented"
		return res
	}
	leaf := st.PeerCertificates[0]
	total := 0
	for _, c := range st.PeerCertificates {
		total += len(c.Raw)
	}
	kt := leaf.PublicKeyAlgorithm.String()
	rsaUnder3072 := false
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		kt = fmt.Sprintf("RSA-%d", bits)
		rsaUnder3072 = bits < 3072
	case *ecdsa.PublicKey:
		kt = "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		kt = "Ed25519"
	}
	res.Detail = fmt.Sprintf("leaf key %s, signature %s, chain %d certs / %d bytes; PQ certificates are not deployed in browsers yet",
		kt, leaf.SignatureAlgorithm, len(st.PeerCertificates), total)
	if strings.Contains(kt, "P-256") || kt == "Ed25519" {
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
	t12ok := t12.state != nil
	if tls13ok && t12ok {
		out = append(out, check.Result{ID: "TLS-12-ACCEPTED", Title: "TLS 1.2 accepted (classical key exchange only)", Status: check.Info,
			Detail: "TLS 1.2 has no standardized PQ key exchange, so clients that only speak it get classical key exchange; TLS 1.3 downgrade protection keeps TLS 1.3 clients off it"})
	}
	res := check.Result{ID: "TLS-12-RSA-KEX", Title: "Static RSA key exchange (no forward secrecy)", Raw: errText(rsa.err)}
	switch {
	case rsa.state != nil:
		res.Status = check.Warn
		res.Detail = "server accepted a TLS_RSA_* suite: the session key is encrypted to the server's long-term RSA key, so recorded traffic is exposed if that key is ever recovered"
		res.Fix = "Remove TLS_RSA_* cipher suites and keep only ECDHE suites for TLS 1.2."
		res.Evidence = check.EvidenceHandshake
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
// (Google Chrome security blog, 2026-12-03).
const ChromeP256Date = "2027-03-15"

// chainP256 flags CA certificates in the served chain whose key is ECDSA P-256.
// Google's announcement names "CA keys" without saying whether roots,
// intermediates or both are meant, and roots are normally not served, so this
// can only ever see intermediates. It is advisory and never changes the posture.
func chainP256(st *tls.ConnectionState) check.Result {
	res := check.Result{ID: "TLS-CHAIN-P256-CA", Title: "ECDSA P-256 CA keys in the served chain (Chrome distrust from " + ChromeP256Date + ")"}
	var hits []string
	cas := 0
	for i, c := range st.PeerCertificates {
		if i == 0 || !c.IsCA {
			continue
		}
		cas++
		if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
			name := c.Subject.CommonName
			if name == "" {
				name = c.Subject.String()
			}
			hits = append(hits, name)
		}
	}
	switch {
	case len(hits) > 0:
		res.Status = check.Warn
		res.Detail = "CA certificate(s) with an ECDSA P-256 key: " + strings.Join(hits, "; ") +
			". Chrome intends to stop trusting P-256 CA keys on " + ChromeP256Date +
			" (the announcement does not say whether roots, intermediates or both)"
		res.Fix = "Ask the CA for a chain that does not use ECDSA P-256 CA keys (ideally CNSA 1.0 compliant) and re-issue before " + ChromeP256Date + "."
	case cas == 0:
		res.Status = check.Info
		res.Detail = "no CA certificates were served (leaf only, or self-signed); the issuing chain cannot be inspected"
	default:
		res.Status = check.Info
		res.Detail = "no served CA certificate uses P-256; the root is usually not sent, so it cannot be checked from here"
	}
	return res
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
		case res.Status == check.Warn && (res.ID == "TLS-HRR-FORCED" || res.ID == "TLS-LARGE-CH"):
			demote(res)
		case res.Status == check.Pass && (res.ID == "TLS-10-ACCEPTED" || res.ID == "TLS-11-ACCEPTED" || res.ID == "TLS-SSL3-ACCEPTED"):
			demote(res)
		case res.Status == check.Pass && res.ID == "TLS-12-RSA-KEX" && res.Evidence == check.EvidenceAlert:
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
