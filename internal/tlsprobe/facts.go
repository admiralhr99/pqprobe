package tlsprobe

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/score"
)

// chainDER returns the served chain as DER, leaf first: from the first
// crypto/tls handshake that completed, else from a raw handshake that did.
func chainDER(st *tls.ConnectionState, r *runner) [][]byte {
	if st != nil && len(st.PeerCertificates) > 0 {
		out := make([][]byte, len(st.PeerCertificates))
		for i, c := range st.PeerCertificates {
			out[i] = c.Raw
		}
		return out
	}
	for _, name := range []string{rawMLDSA, rawPure768, rawPure1024, rawHRR, rawHRRForced} {
		if ro, ok := r.rawOut(name); ok && ro.completed() && len(ro.out.Chain) > 0 {
			return ro.out.Chain
		}
	}
	return nil
}

func chainResults(ch *certinfo.Chain) []check.Result {
	if ch == nil || len(ch.Certs) == 0 {
		return nil
	}
	return []check.Result{chainResult(ch), lifetimeResult(ch)}
}

// chainResult rates the weakest non-root certificate in the served chain.
func chainResult(ch *certinfo.Chain) check.Result {
	res := check.Result{ID: "TLS-CERT-CHAIN", Title: "Weakest non-root certificate in the served chain"}
	w := ch.Certs[ch.WeakestIndex]
	roots := "this machine's system roots"
	if ch.CustomRoots {
		roots = "this machine's system roots plus the --ca-cert bundle"
	}
	trust := ""
	switch {
	case ch.TrustChecked && ch.Trusted:
		trust = "; the chain verifies against " + roots
	case ch.TrustChecked:
		trust = "; the chain does NOT verify against " + roots + " (" + ch.TrustErr + ")"
		if ch.MissingIssuer {
			trust += "; the server did not send the leaf's issuer certificate, so the chain is incomplete as served"
		}
	}
	switch {
	case ch.HostnameChecked && ch.HostnameErr == "":
		trust += "; the leaf covers " + ch.Hostname
	case ch.HostnameChecked:
		trust += "; the leaf does NOT cover " + ch.Hostname + " (" + ch.HostnameErr + ")"
	}
	res.Detail = fmt.Sprintf("%s; weakest non-root link %s (%s)%s", ch.Describe(), w.KeyAlg, w.Tier, trust)
	switch ch.Weakest {
	case certinfo.TierPostQuantum:
		if ch.ClassicalSigner != "" {
			// Every rated key is post-quantum, but the chain still rests on a
			// classical signature, so this is not post-quantum authentication.
			res.Status = check.Info
			res.Detail += ": " + ch.ClassicalSigner
			res.Fix = "Issue the post-quantum certificates from a post-quantum root (or intermediate) so that no signature in the path is classical."
			break
		}
		res.Status = check.Pass
	case certinfo.TierInterim:
		res.Status = check.Info
	case certinfo.TierRSA2048:
		res.Status = check.Info
		res.Fix = "Ask the CA for P-384 or RSA 3072+ intermediates and use a P-384 or RSA 3072+ leaf key where CNSA alignment matters."
	case certinfo.TierClassicalEC:
		res.Status = check.Info
		res.Fix = "Ask the CA for P-384 (or RSA 3072+) intermediates and use a P-384 leaf key where the policy matters; a post-quantum certificate chain is not available from public CAs yet."
	case certinfo.TierWeak:
		res.Status = check.Fail
		res.Detail += ": " + w.WeakReason
		res.Fix = "Replace the certificate: RSA keys under 2048 bits and SHA-1 or MD5 signatures are not accepted by current clients."
	default:
		res.Status = check.Unknown
		res.Detail += ": the algorithm is not recognised"
	}
	return res
}

// lifetimeResult compares the leaf validity with the CA/Browser Forum limits.
func lifetimeResult(ch *certinfo.Chain) check.Result {
	res := check.Result{ID: "TLS-CERT-LIFETIME", Title: "Leaf certificate lifetime against CA/Browser Forum limits"}
	leaf := ch.Leaf()
	days := leaf.Days()
	issued := leaf.NotBefore
	maxDays := certinfo.MaxLifetimeDays(issued)
	public := ch.TrustChecked && ch.SystemTrusted
	renew := "Automate issuance and renewal (ACME); public CAs issue at most 200 days now, 100 days from 2027-03-15 and 47 days from 2029-03-15."
	switch {
	case ch.Expired:
		res.Status = check.Fail
		res.Detail = "the served chain is outside its validity period: " + ch.ExpiredWhat
		res.Fix = "Renew the certificate."
	case days <= 47:
		res.Status = check.Pass
		res.Detail = fmt.Sprintf("%d days, within the 47-day limit that applies from 2029-03-15", days)
	case days <= 100:
		res.Status = check.Pass
		res.Detail = fmt.Sprintf("%d days, within the 100-day limit that applies from 2027-03-15", days)
	case days <= 200:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("%d days: allowed today (200-day limit since 2026-03-15) but over the 100-day limit that starts 2027-03-15", days)
		res.Fix = renew
	case days <= maxDays:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("%d days: allowed when it was issued (limit then %d days); public CAs now issue at most 200", days, maxDays)
		res.Fix = renew
	case public:
		res.Status = check.Warn
		res.Detail = fmt.Sprintf("%d days exceeds the %d-day maximum for a publicly trusted certificate issued on %s", days, maxDays, issued.Format("2006-01-02"))
		res.Fix = renew
	case ch.TrustChecked && ch.Trusted:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("%d days, longer than the %d days public CAs may issue; the chain verifies only through the --ca-cert bundle "+
			"(a private CA), so the public limit is not applied", days, maxDays)
		res.Fix = renew
	case ch.TrustChecked:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("%d days, longer than the %d days public CAs may issue; the chain does not verify against this machine's "+
			"roots (a private CA, an incomplete chain, or a root this machine lacks), so the public limit is not applied", days, maxDays)
		res.Fix = renew
	default:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("%d days, longer than the %d days public CAs may issue; trust could not be checked, so the public limit is not applied", days, maxDays)
		res.Fix = renew
	}
	return res
}

// tlsAuth is the authentication standing of a TLS report: post-quantum only
// when the chain a default client gets is post-quantum end to end, and
// pq-available when that chain is classical but the ML-DSA probe got a
// post-quantum signature.
func tlsAuth(ch *certinfo.Chain, mldsa *check.Result) string {
	auth := check.AuthUnknown
	if ch != nil && ch.WeakestIndex >= 0 {
		switch {
		case ch.PostQuantum():
			auth = check.AuthPQ
		case ch.Weakest != certinfo.TierUnknown:
			auth = check.AuthClassical
		}
	}
	if auth != check.AuthPQ && mldsa != nil && mldsa.Status == check.Pass {
		return check.AuthPQAvailable
	}
	return auth
}

// legacyState folds the TLS 1.0 and 1.1 probes for the score.
func legacyState(r *runner) score.Legacy {
	refused := 0
	for _, key := range []string{"v10", "v11"} {
		lo, ran := r.oldOut(key)
		if !ran {
			continue
		}
		accepted, denied := legacyVerdict(lo)
		switch {
		case accepted:
			return score.LegacyEnabled
		case denied:
			refused++
		}
	}
	if refused == 2 {
		return score.LegacyDisabled
	}
	return score.LegacyInconclusive
}

// scoreFacts gathers what the rubric needs. ok is false when no handshake
// completed, so there is nothing to rate.
func scoreFacts(r *runner, neg, ctrl, t12 outcome, pq uint16, tls13 bool, chain *certinfo.Chain) (score.Facts, bool) {
	f := score.Facts{TLS13: tls13, Legacy: legacyState(r), Chain: chain}
	switch {
	case neg.state != nil:
		f.KexGroup = uint16(neg.state.CurveID)
	case pq != 0:
		f.KexGroup = pq
	case ctrl.state != nil:
		f.KexGroup = uint16(ctrl.state.CurveID)
	case t12.state != nil:
		f.KexGroup = uint16(t12.state.CurveID)
	}
	if t12.state != nil && strings.Contains(tls.CipherSuiteName(t12.state.CipherSuite), "_ECDHE_") {
		f.TLS12ECDHE = true
	}
	return f, tls13 || t12.state != nil
}
