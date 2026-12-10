// Package score computes the optional 100-point rating shown by --score.
//
// The rubric is the one published for rauchg/ismywebsitepostquantum, written
// out again here (this is not that site's code). 100 points are split into
// traffic (60: key exchange 45, protocol 15) and certificates (40: weakest
// non-root certificate 28, leaf lifetime 12). Every point is traceable in
// check.Score.Parts. The score rates a configuration; it never changes a
// posture or an exit code.
//
// Two differences, both from what pqprobe can see or rate:
//   - The P-256 CA rule looks at the CA certificates the server sends. The
//     site also counts the root its own verifier finds, which is often not
//     sent.
//   - A chain whose rated keys are all post-quantum, under a classical root
//     signature, gets 24 here, like the strongest classical tier. The
//     published code has no branch for it and gives 2.
package score

import (
	"fmt"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// Maximum points per rubric line.
const (
	MaxKex      = 45
	MaxProtocol = 15
	MaxChain    = 28
	MaxLifetime = 12
	MaxTotal    = MaxKex + MaxProtocol + MaxChain + MaxLifetime
)

// Legacy says whether TLS 1.0 and 1.1 are still accepted.
type Legacy int

// Legacy states. Inconclusive (a probe timed out) deducts nothing.
const (
	LegacyInconclusive Legacy = iota
	LegacyDisabled
	LegacyEnabled
)

// Facts are the observations the rubric needs.
type Facts struct {
	// KexGroup is the group a modern client ends up with (0: none observed).
	KexGroup uint16
	// TLS13 is true when the server completes a TLS 1.3 handshake.
	TLS13 bool
	// TLS12ECDHE is true when the server completes TLS 1.2 with an ECDHE suite.
	TLS12ECDHE bool
	Legacy     Legacy
	// Chain is the served certificate chain, nil when none was seen.
	Chain *certinfo.Chain
	// Now is the time the dated rules are checked against; zero means now.
	Now time.Time
}

// kexPoints rates a negotiated group.
func kexPoints(g uint16) (int, string) {
	name := rawtls.GroupName(g)
	switch g {
	case rawtls.GroupX25519MLKEM768, rawtls.GroupSecp256r1MLKEM768, rawtls.GroupSecp384r1MLKEM1024,
		rawtls.GroupMLKEM512, rawtls.GroupMLKEM768, rawtls.GroupMLKEM1024:
		return MaxKex, name + " negotiated (post-quantum)"
	case rawtls.GroupX25519Kyber768Draft00:
		return 30, name + " negotiated (pre-standard Kyber draft)"
	case rawtls.GroupSecp384r1, rawtls.GroupSecp521r1:
		return 18, name + " negotiated (classical, larger curve)"
	case rawtls.GroupX25519, rawtls.GroupSecp256r1:
		return 0, name + " negotiated (classical)"
	case 0:
		return 0, "no key exchange observed"
	}
	return 0, name + " negotiated (not rated)"
}

func protocolPoints(f Facts) (int, string) {
	legacy := ""
	switch f.Legacy {
	case LegacyDisabled:
		legacy = "TLS 1.0/1.1 refused"
	case LegacyEnabled:
		legacy = "TLS 1.0/1.1 still accepted"
	default:
		legacy = "TLS 1.0/1.1 inconclusive, not deducted"
	}
	switch {
	case f.TLS13 && f.Legacy == LegacyEnabled:
		return 5, "TLS 1.3, " + legacy
	case f.TLS13:
		return MaxProtocol, "TLS 1.3, " + legacy
	case f.TLS12ECDHE && f.Legacy == LegacyEnabled:
		return 0, "TLS 1.2 with ECDHE only, " + legacy
	case f.TLS12ECDHE:
		return 8, "TLS 1.2 with ECDHE only, " + legacy
	}
	return 0, "no TLS 1.3 and no forward-secret TLS 1.2 observed"
}

// P256CACutoff is the day Apple blocks, and Chrome intends to stop trusting,
// CA certificates with ECDSA P-256 keys. From then the rubric grades a chain
// under such a CA F.
var P256CACutoff = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// p256CA names the first served CA certificate after the leaf that has an
// ECDSA P-256 key, or returns "". Only served certificates are seen: a root
// the server does not send cannot be checked.
func p256CA(c *certinfo.Chain) string {
	if c == nil {
		return ""
	}
	for i := 1; i < len(c.Certs); i++ {
		if x := c.Certs[i]; x.IsCA && x.KeyAlg == "ECDSA-P-256" {
			return x.Subject
		}
	}
	return ""
}

// chainPoints rates the weakest non-root certificate. valid says whether the
// chain counts as valid and non-weak, which gates the lifetime line.
//
// The order is the published one: an expired, untrusted or weak chain first
// (4 points when only the cryptography is weak), then a P-256 CA in the
// served chain (0), then the tier of the weakest link.
func chainPoints(c *certinfo.Chain) (pts int, detail string, valid bool) {
	switch {
	case c == nil || len(c.Certs) == 0:
		return 0, "no certificate observed", false
	case c.Expired:
		return 0, "chain outside its validity period: " + c.ExpiredWhat, false
	case c.TrustChecked && !c.Trusted:
		roots := "the system roots"
		if c.CustomRoots {
			roots = "the system roots plus the --ca-cert bundle"
		}
		return 0, "chain does not verify against " + roots + ": " + c.TrustErr, false
	}
	w := c.Certs[c.WeakestIndex]
	detail = fmt.Sprintf("weakest non-root link %s (%s)", w.KeyAlg, w.Tier)
	if w.WeakReason != "" {
		detail += ": " + w.WeakReason
	}
	if !c.TrustChecked {
		detail += "; trust not verified"
		if c.TrustErr != "" {
			detail += " (" + c.TrustErr + ")"
		}
	}
	if c.Weakest == certinfo.TierWeak {
		// A trusted chain that is in date but uses weak cryptography.
		return 4, detail, false
	}
	if ca := p256CA(c); ca != "" {
		return 0, detail + "; ECDSA P-256 CA " + ca + " (Apple and Chrome distrust P-256 CA keys from " +
			P256CACutoff.Format("2006-01-02") + ")", false
	}
	switch c.Weakest {
	case certinfo.TierPostQuantum:
		if c.ClassicalSigner != "" {
			// Post-quantum keys under a classical signature are rated like
			// the strongest classical tier, not as a post-quantum chain.
			return 24, detail + "; " + c.ClassicalSigner, true
		}
		return MaxChain, detail, true
	case certinfo.TierInterim:
		return 24, detail, true
	case certinfo.TierRSA2048:
		return 18, detail, true
	case certinfo.TierClassicalEC:
		// P-256, Ed25519 or Ed448 without a P-256 CA in the served chain.
		return 2, detail, true
	}
	return 0, detail, false
}

func lifetimePoints(c *certinfo.Chain, valid bool) (int, string) {
	if c == nil || c.Leaf() == nil {
		return 0, "no certificate observed"
	}
	days := c.Leaf().Days()
	if !valid {
		return 0, fmt.Sprintf("%d days; not awarded for an invalid, weak or P-256 CA chain", days)
	}
	if c.PostQuantum() {
		return MaxLifetime, fmt.Sprintf("%d days; full marks for a post-quantum chain", days)
	}
	switch {
	case days <= 100:
		return MaxLifetime, fmt.Sprintf("%d days", days)
	case days <= 200:
		return 8, fmt.Sprintf("%d days", days)
	case days <= 400:
		return 4, fmt.Sprintf("%d days", days)
	}
	return 0, fmt.Sprintf("%d days", days)
}

// chainBroken reports a chain the rubric rates before the P-256 CA rule:
// missing, expired, untrusted or weak.
func chainBroken(c *certinfo.Chain) bool {
	return c == nil || len(c.Certs) == 0 || c.Expired || (c.TrustChecked && !c.Trusted) ||
		c.Weakest == certinfo.TierWeak
}

// Grade maps a total to a letter.
func Grade(total int) string {
	switch {
	case total >= 97:
		return "A+"
	case total >= 88:
		return "A"
	case total >= 82:
		return "A-"
	case total >= 75:
		return "B+"
	case total >= 65:
		return "B"
	case total >= 50:
		return "C"
	case total >= 35:
		return "D"
	}
	return "F"
}

// Compute rates the facts.
func Compute(f Facts) *check.Score {
	kp, kd := kexPoints(f.KexGroup)
	pp, pd := protocolPoints(f)
	cp, cd, valid := chainPoints(f.Chain)
	lp, ld := lifetimePoints(f.Chain, valid)
	s := &check.Score{
		Max: MaxTotal,
		Parts: []check.ScorePart{
			{Name: "Key exchange", Points: kp, Max: MaxKex, Detail: kd},
			{Name: "Protocol", Points: pp, Max: MaxProtocol, Detail: pd},
			{Name: "Certificate chain", Points: cp, Max: MaxChain, Detail: cd},
			{Name: "Leaf lifetime", Points: lp, Max: MaxLifetime, Detail: ld},
		},
	}
	s.Total = kp + pp + cp + lp
	s.Grade = Grade(s.Total)
	s.Notes = append(s.Notes,
		"rubric as published for ismywebsitepostquantum, written out again here; it rates a configuration and never changes the posture")
	if p256CA(f.Chain) != "" {
		now := f.Now
		if now.IsZero() {
			now = time.Now()
		}
		cutoff := P256CACutoff.Format("2006-01-02")
		switch {
		case !now.Before(P256CACutoff):
			s.Grade = "F"
			s.Notes = append(s.Notes, "graded F: the chain has an ECDSA P-256 CA, which Apple and Chrome distrust from "+cutoff)
		case !chainBroken(f.Chain):
			s.Notes = append(s.Notes, "certificate points withheld: the chain has an ECDSA P-256 CA, which Apple and Chrome distrust from "+
				cutoff+" (graded F from that day)")
		default:
			s.Notes = append(s.Notes, "the chain has an ECDSA P-256 CA: graded F from "+cutoff)
		}
	}
	if s.Total < 97 && cp < MaxChain {
		s.Notes = append(s.Notes, "A+ needs a post-quantum certificate chain, which no public CA issues yet")
	}
	return s
}
