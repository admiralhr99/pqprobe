package tlsprobe

import (
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// rawEKCheck is the raw probe that sends an out-of-range ML-KEM key.
const rawEKCheck = "mlkem-ek-check"

// ekCheckHello offers only hybrid group g, with a key share whose ML-KEM
// encapsulation key fails the FIPS 203 section 7.2 check.
func ekCheckHello(g uint16) rawtls.Hello {
	h := single(g)
	h.InvalidEncapsulationKey = true
	return h
}

// ekCheckResult reports whether the server rejected an ML-KEM encapsulation
// key with a coefficient that is not below q. RFC 10024 (section 4) requires
// the server to run the check of FIPS 203 section 7.2 on the client's key and
// abort with illegal_parameter when it fails. A server that skips the check
// still encapsulates to a key that is not a valid ML-KEM key.
func ekCheckResult(g uint16, ro rawOutcome) check.Result {
	name := rawtls.GroupName(g)
	res := check.Result{ID: "TLS-MLKEM-EKCHECK", Title: "ML-KEM encapsulation-key check (RFC 10024) for " + name, Raw: rawText(ro)}
	o := ro.out
	switch {
	case o != nil && o.Alert != nil && o.Alert.Desc == 47:
		res.Status, res.Evidence = check.Pass, check.EvidenceAlert
		res.Detail = "the server refused a " + name + " share whose ML-KEM key has a coefficient of 4095 (not below q = 3329) with illegal_parameter, as RFC 10024 requires"
	case o != nil && o.Alert != nil && !o.TLS13():
		res.Status, res.Evidence = check.Pass, check.EvidenceAlert
		res.Detail = "the server refused the invalid ML-KEM key, with " + o.Alert.String() + " rather than the illegal_parameter alert RFC 10024 names"
	case o != nil && o.TLS13() && o.Group == g && !o.HRR:
		res.Status, res.Evidence = check.Fail, check.EvidenceKeyShare
		res.Detail = "the server selected " + name + " and answered a share whose ML-KEM encapsulation key has a coefficient of 4095, which is not below q = 3329: " +
			"it skipped the encapsulation-key check of FIPS 203 section 7.2, which RFC 10024 requires"
		res.Fix = "Update the TLS library; FIPS 203 makes the input check part of encapsulation, and RFC 10024 requires the server to abort with illegal_parameter."
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}
