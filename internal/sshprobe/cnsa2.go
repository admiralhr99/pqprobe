package sshprobe

import (
	"context"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// RequireCNSA2 is the value of Options.Require for the CNSA 2.0 gate.
const RequireCNSA2 = "cnsa2"

const cnsa2KexName = "mlkem1024nistp384-sha384"

// cnsa2HostKeyAlgs are the host-key signature algorithms the gate accepts:
// ML-DSA-87/P-384, and during the transition ECDSA on P-384 or P-521. RSA is
// left out because its size is not checked here.
var cnsa2HostKeyAlgs = []string{mldsaP384Name, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}

const cnsa2SSHFix = "Offer mlkem1024nistp384-sha384 (OpenSSH built with ML-KEM-1024 support; check `ssh -Q kex`) and a host key the gate accepts: " +
	"ssh-keygen -t mldsa87-p384 (OpenSSH development tree) or, during the transition, ssh-keygen -t ecdsa -b 384, listed in HostKey."

// cnsa2Result is SSH-REQUIRE for --require cnsa2: a key exchange with
// mlkem1024nistp384-sha384 whose host-key signature, offered only the
// algorithms above, verifies.
func cnsa2Result(ctx context.Context, o Options, ki *KexInit) check.Result {
	res := check.Result{ID: "SSH-REQUIRE", Title: "Required: CNSA 2.0 (transitional)"}
	need := "mlkem1024nistp384-sha384 key exchange signed with ssh-mldsa87-p384, or during the transition ecdsa-sha2-nistp384 or -nistp521"
	var unmet []string
	if !seenIn(ki.Kex, cnsa2KexName) {
		unmet = append(unmet, "mlkem1024nistp384-sha384 is not offered")
	}
	var offer []string
	for _, a := range cnsa2HostKeyAlgs {
		if seenIn(ki.HostKeys, a) {
			offer = append(offer, a)
		}
	}
	if len(offer) == 0 {
		unmet = append(unmet, "no host key of these types (the server offers "+cleanText(strings.Join(ki.HostKeys, ", "))+")")
	}
	if len(unmet) > 0 {
		res.Status, res.Evidence, res.Fix = check.Fail, check.EvidenceAdvertised, cnsa2SSHFix
		res.Detail = "does not satisfy --require cnsa2 (" + need + "): " + strings.Join(unmet, "; ")
		return res
	}
	var m kexMethod
	for _, h := range hybridMethods {
		if h.name == cnsa2KexName {
			m = h
		}
	}
	ex := runExchange(ctx, o, m, offer)
	res.Raw = ex.raw
	switch {
	case ex.outcome == OutcomeVerified:
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "satisfies --require cnsa2: a mlkem1024nistp384-sha384 exchange completed and its " + ex.hostKey.Alg + " signature verified"
		if ex.hostKey.Type != mldsaP384Name {
			res.Detail += "; the host key is classical (allowed during the transition until ssh-mldsa87-p384 is available)"
		}
	case ex.outcome == OutcomeRefused || ex.outcome == OutcomeBadSignature || ex.outcome == OutcomeMalformed:
		res.Status, res.Fix, res.Evidence = check.Fail, cnsa2SSHFix, check.EvidenceReply
		res.Detail = "does not satisfy --require cnsa2 (" + need + "): the exchange did not complete: " + ex.detail
	default:
		res.Status = check.Unknown
		res.Detail = "--require cnsa2 cannot be confirmed: the mlkem1024nistp384-sha384 exchange gave no clear answer: " + ex.detail
	}
	return res
}
