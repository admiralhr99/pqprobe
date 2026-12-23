package tlsprobe

import (
	"crypto/tls"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// des3Key is the crypto/tls handshake that offers only 3DES suites.
const des3Key = "3des"

// des3Suites are the 3DES (TDEA) suites crypto/tls implements: 112-bit
// security and a 64-bit block (Sweet32). crypto/tls offers them only when they
// are listed explicitly, as here.
var des3Suites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

// des3Result reports whether the server accepts a 3DES suite. It concerns
// legacy TLS 1.0 to 1.2 clients and never changes the key-exchange posture.
// NIST IR 8547 (October 2026) disallows 112-bit symmetric algorithms after
// 2030, and TDEA's 64-bit block is broken for long sessions (Sweet32).
func des3Result(oc outcome) check.Result {
	res := check.Result{ID: "TLS-3DES", Title: "3DES cipher suites (112-bit, 64-bit block)", Raw: errText(oc.err)}
	switch {
	case oc.state != nil || oc.acceptedBeforeCertCheck():
		name := "a 3DES suite"
		if oc.state != nil {
			name = tls.CipherSuiteName(oc.state.CipherSuite)
		}
		res.Status, res.Evidence = check.Warn, check.EvidenceHandshake
		if oc.state == nil {
			res.Evidence = check.EvidenceServerHello
		}
		res.Detail = "the server accepted " + name + " from a client that offered nothing else: 3DES gives 112-bit security with a 64-bit block " +
			"(Sweet32 recovers data from long sessions), and NIST IR 8547 disallows 112-bit symmetric algorithms after 2030"
		res.Fix = "Remove the 3DES (DES-CBC3, TLS_*_3DES_EDE_CBC_SHA) suites; keep AES-GCM or ChaCha20-Poly1305."
	case refusedTLS12(oc.err) || rejected(oc.err):
		res.Status, res.Evidence = check.Pass, check.EvidenceAlert
		res.Detail = "a client offering only 3DES suites (TLS 1.0 to 1.2) was refused"
	default:
		return inconclusive(res, errText(oc.err))
	}
	return res
}
