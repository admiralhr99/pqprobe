package tlsprobe

import (
	"crypto/tls"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// fallbackOf answers: does a client without post-quantum support still connect?
// The X25519-only control is the base. A refusal by alert is confirmed with a
// client that offers every classical group before it counts, because an
// X25519-only client is also refused by a server that merely lacks X25519.
func fallbackOf(ctrl, t12 outcome, confirm rawOutcome, confirmRan, tls13Seen, tls12Only bool) (string, string) {
	switch {
	case ctrl.state != nil && ctrl.state.Version == tls.VersionTLS13:
		return check.FallbackAccepted, "an X25519-only TLS 1.3 client completed a handshake"
	case tls12Only && t12.state != nil:
		return check.FallbackAccepted, "a TLS 1.2 client completed a handshake"
	case tls12Only:
		return check.FallbackAccepted, "the server answers older-version clients (its highest version is below TLS 1.2)"
	case rejected(ctrl.err) && tls13Seen && confirmRan:
		accepted, refused := classicalVerdict(confirm)
		switch {
		case accepted:
			return check.FallbackAccepted, "an X25519-only client was refused, but one offering X25519, P-256, P-384 and P-521 was served"
		case refused:
			return check.FallbackRefused, "clients offering only classical groups (X25519, P-256, P-384, P-521) are refused with an alert"
		}
	}
	return check.FallbackUnknown, "could not be confirmed (timeout, reset or no TLS 1.3 handshake to compare against)"
}

// decideMode labels how the server treats clients with and without PQ support.
func decideMode(p check.Posture, hybridPass, purePass, negHybrid, negFailed bool, fallback string) string {
	switch {
	case p == check.PostureClassical:
		return check.ModeClassicalOnly
	case hybridPass && fallback == check.FallbackRefused:
		return check.ModeHybridRequired
	case !hybridPass && purePass && fallback == check.FallbackRefused:
		return check.ModePurePQRequired
	case hybridPass && fallback == check.FallbackAccepted && negHybrid:
		return check.ModeHybridPreferred
	case (hybridPass || purePass) && fallback == check.FallbackAccepted && !negHybrid && !negFailed:
		return check.ModeClassicalPreferred
	}
	return check.ModeUnknown
}

var modeText = map[string]string{
	check.ModeHybridPreferred:    "a hybrid group is accepted and a default client gets it; clients without PQ support are still served",
	check.ModeHybridRequired:     "a hybrid group is accepted and clients without PQ support are refused",
	check.ModePurePQRequired:     "only pure ML-KEM groups are accepted as post-quantum and classical-only clients are refused; clients that offer hybrid groups cannot connect",
	check.ModeClassicalPreferred: "a PQ group is accepted, but a default client is given a classical group",
	check.ModeClassicalOnly:      "no post-quantum group is accepted",
	check.ModeUnknown:            "the mode could not be determined from the probes that completed",
}

func modeResult(mode, fallback, fbDetail string, tls12Only bool) check.Result {
	res := check.Result{
		ID: "TLS-MODE", Title: "Server mode: how clients with and without PQ support are treated",
		Status: check.Info, Evidence: check.EvidenceDerived,
	}
	res.Detail = mode + ": " + modeText[mode]
	if tls12Only {
		res.Detail += " (the server has no TLS 1.3)"
	}
	if fallback != check.FallbackUnknown {
		res.Evidence = check.EvidenceComparison
	}
	res.Detail += "; fallback " + fallback + ": " + fbDetail
	return res
}

// requireResult checks the mode against --require. Both values need the mode to
// be known: an undetermined mode is "unknown", never a pass or a fail.
func requireResult(req, mode string) check.Result {
	res := check.Result{ID: "TLS-REQUIRE", Title: "Required mode: " + req, Evidence: check.EvidenceDerived}
	var pass, fail bool
	var need string
	switch req {
	case RequireHybrid:
		need = "a hybrid group accepted and used by a default client"
		pass = mode == check.ModeHybridPreferred || mode == check.ModeHybridRequired
		fail = mode == check.ModeClassicalPreferred || mode == check.ModeClassicalOnly || mode == check.ModePurePQRequired
	case RequirePQOnly:
		need = "post-quantum key exchange with no classical fallback"
		pass = mode == check.ModeHybridRequired || mode == check.ModePurePQRequired
		fail = mode == check.ModeHybridPreferred || mode == check.ModeClassicalPreferred || mode == check.ModeClassicalOnly
	case RequireCNSA2:
		// Only reached when no TLS was spoken (STARTTLS refused): the full
		// check is cnsa2Result.
		need = "TLS 1.3 with ML-KEM-1024 key exchange"
		fail = mode == check.ModeClassicalOnly || mode == check.ModeClassicalPreferred
	}
	switch {
	case pass:
		res.Status = check.Pass
		res.Detail = "mode " + mode + " satisfies --require " + req + " (" + need + ")"
	case fail:
		res.Status = check.Fail
		res.Detail = "mode " + mode + " does not satisfy --require " + req + " (" + need + ")"
		switch req {
		case RequireHybrid:
			res.Fix = fixText
		case RequireCNSA2:
			res.Fix = cnsa2Fix
		default:
			res.Fix = "Offer only post-quantum groups in the server's group list so clients without one are refused (OpenSSL: Groups = X25519MLKEM768:SecP384r1MLKEM1024). " +
				"This locks out every client without hybrid support: check the client population first."
		}
	default:
		res.Status, res.Evidence = check.Unknown, ""
		res.Detail = "the mode could not be determined, so --require " + req + " cannot be confirmed"
	}
	return res
}

// relyOnRefusal reports whether a mode was concluded from a server refusing
// something, which a TLS-intercepting network can fake; the control gate
// downgrades these to unknown when its control endpoint fails.
func relyOnRefusal(mode string) bool {
	return mode == check.ModeClassicalOnly || mode == check.ModeHybridRequired || mode == check.ModePurePQRequired
}
