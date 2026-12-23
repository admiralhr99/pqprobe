package tlsprobe

import (
	"crypto/tls"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// Probes of TLS-P384: where a client lands when no hybrid group is in play.
// Chrome lists x25519 first with an x25519 share; Firefox Nightly (bug
// 2100703) and Go 1.27.5 list secp384r1 first with a secp384r1 share, after
// the NSA advisory of 2026-12-02 named P-384 and P-521 as the curves to keep.
const (
	rawP384       = "p384-only"
	rawClsX25519  = "classical-x25519-first"
	rawClsP384    = "classical-p384-first"
	goTLS12P384   = "t12-p384"
	p384FixConfig = "OpenSSL: Groups = X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1 (or list secp384r1 before X25519). " +
		"nginx: ssl_ecdh_curve with the same list. Go: crypto/tls offers P-384 by default and ranks it first from Go 1.27.5."
)

// p384Probes runs the secp384r1-only handshake and the two classical
// clients. They are TLS 1.3 hellos; a TLS 1.2 handshake restricted to P-384
// covers servers without TLS 1.3.
func (r *runner) p384Probes(verify rawtls.Options) {
	x, p256, p384 := rawtls.GroupX25519, rawtls.GroupSecp256r1, rawtls.GroupSecp384r1
	r.rawHS(rawP384, single(p384), verify)
	r.rawHS(rawClsX25519, rawtls.Hello{Groups: []uint16{x, p256, p384}, Shares: []uint16{x}}, rawtls.Options{})
	r.rawHS(rawClsP384, rawtls.Hello{Groups: []uint16{p384, x, p256}, Shares: []uint16{p384}}, rawtls.Options{})
	r.goHS(goTLS12P384, []tls.CurveID{tls.CurveP384}, tls.VersionTLS12, tls.VersionTLS12, nil)
}

// landing says which group a classical client ends up with: the group of the
// ServerHello, or the one a HelloRetryRequest asks for.
func landing(ro rawOutcome) (string, uint16, bool) {
	g, ok := chosen(ro.out)
	if !ok {
		return "", 0, false
	}
	s := rawtls.GroupName(g)
	if ro.out.HRR {
		s += " (after a HelloRetryRequest)"
	}
	return s, g, true
}

// p384Result reports whether the server accepts secp384r1 and what the two
// kinds of classical client end up with.
func p384Result(one, chromeLike, p384First rawOutcome, t12 outcome, t12Ran, tls13Seen, tls12Only bool) check.Result {
	res := check.Result{ID: "TLS-P384", Title: "P-384 key exchange and the classical fallback",
		Raw: joinRaw(rawText(one), joinRaw(rawText(chromeLike), rawText(p384First)))}
	p384 := rawtls.GroupSecp384r1
	acc13 := one.completed() && one.out.Group == p384
	acc12 := t12Ran && t12.state != nil && t12.state.CurveID == tls.CurveP384
	refused12 := t12Ran && t12.state == nil && !t12.certReq && rejected(t12.err)

	if tls12Only {
		switch {
		case acc12:
			res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
			res.Detail = "secp384r1 accepted in TLS 1.2 (the server has no TLS 1.3, so there is no hybrid group to prefer)"
		case refused12:
			res.Status, res.Evidence, res.Fix = check.Info, check.EvidenceAlert, "Enable secp384r1 for ECDHE. "+p384FixConfig
			res.Detail = "a TLS 1.2 client offering only secp384r1 was refused"
		default:
			return inconclusive(res, joinRaw(res.Raw, errText(t12.err)))
		}
		return res
	}

	var parts []string
	switch {
	case acc13:
		res.Evidence = check.EvidenceHandshake
		parts = append(parts, "secp384r1 accepted in TLS 1.3 (handshake verified)")
	case one.refused() && tls13Seen:
		res.Evidence = check.EvidenceAlert
		parts = append(parts, "secp384r1 refused in TLS 1.3")
	default:
		return inconclusive(res, res.Raw)
	}
	if acc12 {
		parts = append(parts, "and in TLS 1.2")
	}
	a, _, okA := landing(chromeLike)
	b, gb, okB := landing(p384First)
	if okA {
		parts = append(parts, "a classical client that lists x25519 first (Chrome) gets "+a)
	}
	if okB {
		parts = append(parts, "one that lists secp384r1 first with a secp384r1 share (Firefox Nightly, Go 1.27.5) gets "+b)
	}
	res.Detail = strings.Join(parts, "; ")

	switch {
	case !acc13:
		res.Status = check.Info
		res.Fix = "Enable secp384r1 after the hybrid groups, so clients without a hybrid can use the curve the NSA advisory keeps. " + p384FixConfig
	case okB && gb != p384:
		res.Status = check.Info
		res.Fix = "The server moves a client that prefers secp384r1 to " + rawtls.GroupName(gb) +
			": rank secp384r1 above x25519 and secp256r1 if you follow the NSA advisory. " + p384FixConfig
	default:
		res.Status = check.Pass
	}
	return res
}
