package tlsprobe

import (
	"crypto/tls"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// cnsa2Fix is the configuration side of a failed --require cnsa2.
const cnsa2Fix = "Offer TLS 1.3 with SecP384r1MLKEM1024 (OpenSSL 3.5+: Groups = X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1; " +
	"Go 1.26+ offers it when listed in CurvePreferences) and serve a chain on P-384 or RSA-3072+ keys, moving to ML-DSA-87 when your CA issues it."

// cnsa2Probes adds the ML-KEM-1024 probes the profile leaves out: the quick
// profile tries only the first hybrid, and only the thorough one tries pure
// ML-KEM-1024.
func (r *runner) cnsa2Probes(verify rawtls.Options) {
	if r.quick() {
		r.goHS(kexKey(hybrid1024()), []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.VersionTLS13, tls.VersionTLS13, nil)
	}
	if !r.thorough() {
		r.rawHS(rawPure1024, single(rawtls.GroupMLKEM1024), verify)
	}
}

// hybrid1024 is the SecP384r1MLKEM1024 entry of Hybrids.
func hybrid1024() group {
	for _, g := range Hybrids {
		if g.curve == tls.SecP384r1MLKEM1024 {
			return g
		}
	}
	panic("tlsprobe: SecP384r1MLKEM1024 missing from Hybrids")
}

// cnsa2Require gathers the probes cnsa2Result reads.
func (r *runner) cnsa2Require(tls13Seen, tls12Only bool, chain *certinfo.Chain) check.Result {
	hy, hyRan := r.goOut(kexKey(hybrid1024()))
	pure, pureRan := r.rawOut(rawPure1024)
	return cnsa2Result(hy, hyRan, pure, pureRan, tls13Seen, tls12Only, chain)
}

// cnsa2Chain sorts the served chain (a served trust anchor aside) into what
// CNSA 2.0 accepts: ML-DSA-87 keys, and during the transition P-384, P-521 or
// RSA of 3072 bits and more. bad names the certificates outside both.
func cnsa2Chain(ch *certinfo.Chain) (allPQ bool, bad []string) {
	allPQ = true
	for i, c := range ch.Certs {
		if i > 0 && c.IsCA && c.SelfSigned {
			continue
		}
		switch {
		case c.KeyAlg == "ML-DSA-87":
		case c.Tier == certinfo.TierInterim:
			allPQ = false
		default:
			allPQ = false
			who := c.Subject
			if who == "" {
				who = "certificate " + strconv.Itoa(i)
			}
			bad = append(bad, who+" ("+c.KeyAlg+")")
		}
	}
	return allPQ, bad
}

// cnsa2Result is TLS-REQUIRE for --require cnsa2, the transitional reading:
// TLS 1.3, an ML-KEM-1024 group (the SecP384r1MLKEM1024 hybrid or pure
// MLKEM1024) and a chain on ML-DSA-87 or the CNSA 1.0 keys still allowed
// while public CAs cannot issue ML-DSA-87.
func cnsa2Result(hy outcome, hyRan bool, pure rawOutcome, pureRan, tls13Seen, tls12Only bool, chain *certinfo.Chain) check.Result {
	res := check.Result{ID: "TLS-REQUIRE", Title: "Required: CNSA 2.0 (transitional)", Evidence: check.EvidenceDerived}
	need := "TLS 1.3, ML-KEM-1024 key exchange (SecP384r1MLKEM1024 or MLKEM1024) and a chain on ML-DSA-87, P-384, P-521 or RSA-3072+ keys"

	var kexOK, kexOpen bool
	var kexName string
	if hyRan {
		switch {
		case hy.state != nil && hy.state.CurveID == tls.SecP384r1MLKEM1024:
			kexOK, kexName = true, "SecP384r1MLKEM1024"
		case hy.state == nil && !rejected(hy.err):
			kexOpen = true
		}
	}
	if pureRan && !kexOK {
		switch {
		case pure.completed() && pure.out.Group == rawtls.GroupMLKEM1024:
			kexOK, kexOpen, kexName = true, false, "MLKEM1024"
		case !pure.refused():
			kexOpen = true
		}
	}

	var unmet, open []string
	switch {
	case tls12Only:
		unmet = append(unmet, "no TLS 1.3")
	case !tls13Seen:
		open = append(open, "TLS 1.3 support")
	}
	switch {
	case kexOK:
	case kexOpen:
		open = append(open, "the ML-KEM-1024 groups (no clear answer)")
	case !tls12Only:
		unmet = append(unmet, "neither SecP384r1MLKEM1024 nor MLKEM1024 accepted")
	}
	allPQ := false
	switch {
	case chain == nil || len(chain.Certs) == 0:
		open = append(open, "the certificate chain (none read)")
	default:
		var bad []string
		allPQ, bad = cnsa2Chain(chain)
		if len(bad) > 0 {
			unmet = append(unmet, "keys outside CNSA 2.0 and CNSA 1.0: "+strings.Join(bad, ", "))
		}
	}

	switch {
	case len(unmet) > 0:
		res.Status, res.Fix = check.Fail, cnsa2Fix
		res.Detail = "does not satisfy --require cnsa2 (" + need + "): " + strings.Join(unmet, "; ")
	case len(open) > 0:
		res.Status, res.Evidence = check.Unknown, ""
		res.Detail = "--require cnsa2 cannot be confirmed: " + strings.Join(open, "; ") + " could not be determined"
	default:
		res.Status = check.Pass
		res.Detail = "satisfies --require cnsa2: TLS 1.3 with " + kexName
		if allPQ {
			res.Detail += " and an ML-DSA-87 chain"
		} else {
			res.Detail += "; the chain uses CNSA 1.0 keys (P-384, P-521 or RSA-3072+), allowed during the transition until ML-DSA-87 certificates are available"
		}
	}
	return res
}
