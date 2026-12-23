package ikeprobe

import (
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// ikeFix is the configuration side of a missing ML-KEM key exchange.
const ikeFix = "strongSwan 6.0+ (ml plugin, or openssl with OpenSSL 3.5+): proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768 " +
	"(CNSA 2.0: aes256gcm16-prfsha384-ecp384-ke1_mlkem1024), before the classical proposals; the slot (ke1_) must match on both peers. " +
	"Other stacks: ML-KEM as an additional key exchange (RFC 9370, draft-ietf-ipsecme-ikev2-mlkem)."

func errText(oc outcome) string {
	switch {
	case oc.err != nil:
		return oc.err.Error()
	case oc.resp != nil && len(oc.resp.errors) > 0:
		var s []string
		for _, e := range oc.resp.errors {
			s = append(s, notifyName(e))
		}
		return "notify: " + strings.Join(s, ", ")
	}
	return ""
}

func notifyName(t uint16) string {
	switch t {
	case nNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN"
	case nInvalidKEPayload:
		return "INVALID_KE_PAYLOAD"
	case nInvalidSyntax:
		return "INVALID_SYNTAX"
	}
	return "error " + strconv.Itoa(int(t))
}

func unknownResult(id, title string, oc outcome) check.Result {
	return check.Result{ID: id, Title: title, Status: check.Unknown,
		Detail: "inconclusive (no answer, an error, or an answer that cannot be attributed); not counted as a finding", Raw: errText(oc)}
}

// notifyIn reports whether any answered probe carried notify t.
func notifyIn(t uint16, ocs ...outcome) (seen, answered bool) {
	for _, oc := range ocs {
		if oc.resp != nil && oc.accepted() {
			answered = true
			if _, ok := oc.resp.notifies[t]; ok {
				return true, true
			}
		}
	}
	return false, answered
}

func hybridResult(hy outcome) check.Result {
	title := "ML-KEM additional key exchange (RFC 9370 ADDKE)"
	switch {
	case hy.hybrid():
		res := check.Result{ID: "IKE-KE-HYBRID", Title: title, Status: check.Pass, Evidence: check.EvidenceSASelected,
			Detail: "the responder selected " + selection(hy) + " from a proposal that requires an ML-KEM additional key exchange"}
		if _, ok := hy.resp.notifies[nIntermediateSupport]; !ok {
			res.Status = check.Warn
			res.Detail += ", but it did not announce IKE_INTERMEDIATE (RFC 9242), which the additional exchange needs"
			res.Fix = "Update the IKE daemon: RFC 9370 requires INTERMEDIATE_EXCHANGE_SUPPORTED with an additional key exchange."
		}
		return res
	case hy.refused:
		return check.Result{ID: "IKE-KE-HYBRID", Title: title, Status: check.Fail, Evidence: check.EvidenceAlert,
			Detail: "the responder answered NO_PROPOSAL_CHOSEN to proposals that require ML-KEM-768, ML-KEM-1024 or ML-KEM-512 as an additional key exchange",
			Fix:    ikeFix, Raw: errText(hy)}
	case hy.accepted():
		return check.Result{ID: "IKE-KE-HYBRID", Title: title, Status: check.Fail, Evidence: check.EvidenceSASelected,
			Detail: "the responder selected " + selection(hy) + " and dropped the additional key exchange transforms: it does not implement RFC 9370",
			Fix:    ikeFix}
	}
	return unknownResult("IKE-KE-HYBRID", title, hy)
}

func negotiatedResult(mx, hy outcome) check.Result {
	title := "Key exchange an initiator offering ML-KEM first gets"
	switch {
	case mx.hybrid():
		return check.Result{ID: "IKE-KE-NEGOTIATED", Title: title, Status: check.Pass, Evidence: check.EvidenceSASelected,
			Detail: "offered hybrid proposals first and classical ones after, the initiator gets " + selection(mx)}
	case mx.accepted() && hy.hybrid():
		return check.Result{ID: "IKE-KE-NEGOTIATED", Title: title, Status: check.Warn, Evidence: check.EvidenceComparison,
			Detail: "the responder picked the classical proposal " + selection(mx) + " although it accepts an ML-KEM additional key exchange when nothing else is offered",
			Fix:    "Put the proposal with the ML-KEM additional key exchange before the classical proposals in the responder's configuration."}
	case mx.accepted():
		return check.Result{ID: "IKE-KE-NEGOTIATED", Title: title, Status: check.Fail, Evidence: check.EvidenceSASelected,
			Detail: "classical: " + selection(mx), Fix: ikeFix}
	}
	return unknownResult("IKE-KE-NEGOTIATED", title, mx)
}

// decide derives mode, fallback and posture from the probes.
func decide(cl, hy, mx, pu outcome) (mode, fallback string, posture check.Posture) {
	fallback = check.FallbackUnknown
	switch {
	case cl.accepted():
		fallback = check.FallbackAccepted
	case cl.refused:
		fallback = check.FallbackRefused
	}
	pure := pu.accepted() && IsMLKEM(pu.selectedKE())
	switch {
	case hy.hybrid() && mx.hybrid() && cl.refused:
		return check.ModeHybridRequired, fallback, check.PosturePQ
	case hy.hybrid() && mx.hybrid():
		return check.ModeHybridPreferred, fallback, check.PosturePQ
	case hy.hybrid() && mx.accepted():
		return check.ModeClassicalPreferred, fallback, check.PosturePartial
	case pure && hy.refused && cl.refused:
		return check.ModePurePQRequired, fallback, check.PosturePQ
	case pure && cl.accepted():
		return check.ModeClassicalPreferred, fallback, check.PosturePartial
	case (hy.refused || (hy.accepted() && !hy.hybrid())) && cl.accepted():
		return check.ModeClassicalOnly, fallback, check.PostureClassical
	}
	return check.ModeUnknown, fallback, check.PostureUnknown
}

func modeResult(mode, fallback string) check.Result {
	res := check.Result{ID: "IKE-MODE", Title: "How the responder treats initiators with and without ML-KEM", Status: check.Info,
		Detail: mode + "; an initiator without ML-KEM is " + strings.TrimPrefix(fallback, "classical-")}
	if mode == check.ModeUnknown {
		res.Status = check.Unknown
	}
	if fallback == check.FallbackUnknown {
		res.Detail = mode + "; whether an initiator without ML-KEM is served is unknown"
	}
	if fallback == check.FallbackRefused {
		res.Evidence = check.EvidenceAlert
	}
	return res
}

func pureResult(pu outcome) check.Result {
	title := "ML-KEM as the IKE_SA_INIT key exchange (no classical part)"
	want := map[uint16]int{KEMLKEM768: 1088, KEMLKEM1k: 1568}
	switch {
	case pu.accepted() && IsMLKEM(pu.selectedKE()):
		ke := pu.selectedKE()
		if pu.resp.keGroup == ke && pu.resp.keLen == want[ke] {
			return check.Result{ID: "IKE-PURE-MLKEM", Title: title, Status: check.Pass, Evidence: check.EvidenceKeyShare,
				Detail: "the responder selected " + KEName(ke) + " and sent a ciphertext of the size FIPS 203 defines (" + strconv.Itoa(want[ke]) + " bytes)"}
		}
		return check.Result{ID: "IKE-PURE-MLKEM", Title: title, Status: check.Warn, Evidence: check.EvidenceSASelected,
			Detail: "the responder selected " + KEName(ke) + " but its KE payload is " + KEName(pu.resp.keGroup) + " with " + strconv.Itoa(pu.resp.keLen) + " bytes"}
	case pu.refused:
		return check.Result{ID: "IKE-PURE-MLKEM", Title: title, Status: check.Info, Evidence: check.EvidenceAlert,
			Detail: "not accepted; ML-KEM as an additional key exchange next to a classical one (IKE-KE-HYBRID) is the usual form"}
	case pu.wantedKE != 0 && !IsMLKEM(pu.wantedKE):
		return check.Result{ID: "IKE-PURE-MLKEM", Title: title, Status: check.Info, Evidence: check.EvidenceAlert,
			Detail: "the responder asked for " + KEName(pu.wantedKE) + " instead (INVALID_KE_PAYLOAD)"}
	}
	r := unknownResult("IKE-PURE-MLKEM", title, pu)
	r.Detail += "; an ML-KEM-1024 request exceeds a 1500-byte MTU and IKE_SA_INIT cannot be fragmented by IKEv2 itself"
	return r
}

func requireResult(req string, cl, mx, cn outcome) check.Result {
	switch req {
	case RequireHybrid, RequirePQOnly:
		title := "Required: hybrid (ML-KEM additional key exchange)"
		if req == RequirePQOnly {
			title = "Required: pq-only (initiators without ML-KEM refused)"
		}
		res := check.Result{ID: "IKE-REQUIRE", Title: title}
		switch {
		case mx.hybrid() && (req == RequireHybrid || cl.refused):
			res.Status, res.Detail, res.Evidence = check.Pass, "met: "+selection(mx), check.EvidenceSASelected
			if req == RequirePQOnly {
				res.Evidence = check.EvidenceAlert
			}
		case mx.accepted() && !mx.hybrid():
			res.Status, res.Detail, res.Fix = check.Fail, "not met: an initiator offering ML-KEM first gets "+selection(mx), ikeFix
		case req == RequirePQOnly && cl.accepted():
			res.Status, res.Detail, res.Evidence = check.Fail, "not met: an initiator without ML-KEM is still served ("+selection(cl)+")", check.EvidenceSASelected
			res.Fix = "Remove the classical proposals once every initiator offers ML-KEM."
		default:
			res.Status, res.Detail = check.Unknown, "cannot be decided from the responder's answers"
		}
		return res
	case RequireCNSA2:
		res := check.Result{ID: "IKE-REQUIRE", Title: "Required: CNSA 2.0 (ecp384 + ML-KEM-1024, AES-256-GCM, SHA-384)"}
		switch {
		case meetsCNSA2(cn):
			res.Status, res.Evidence = check.Pass, check.EvidenceSASelected
			res.Detail = "met: the responder selected " + selection(cn) + " from a proposal limited to AES-256-GCM, SHA-384/512, ecp384/ecp521 and ML-KEM-1024"
		case cn.refused || (cn.accepted() && !cn.hybrid()):
			res.Status, res.Evidence = check.Fail, check.EvidenceAlert
			res.Detail = "not met: the responder does not accept ecp384 or ecp521 with ML-KEM-1024 as an additional key exchange under AES-256-GCM and SHA-384"
			res.Fix = "strongSwan: proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"
		default:
			res.Status, res.Detail, res.Raw = check.Unknown, "cannot be decided from the responder's answers", errText(cn)
		}
		return res
	}
	return check.Result{}
}

func assemble(rep *check.Report, o Options, out map[string]outcome) {
	cl, hy, mx := out["classical"], out["hybrid"], out["mixed"]
	pu, ranPure := out["pure"]
	cn := out["cnsa2"]
	if !cl.answered && !hy.answered && !mx.answered && !pu.answered {
		rep.Add(check.Result{ID: "IKE-SA-INIT", Title: "IKEv2 responder", Status: check.Unknown,
			Detail: "no IKE_SA_INIT response: the port is filtered, nothing listens there, or the responder rate-limits", Raw: errText(cl)})
		if o.Require != "" {
			rep.Add(check.Result{ID: "IKE-REQUIRE", Title: "Required: " + o.Require, Status: check.Unknown,
				Detail: "--require cannot be confirmed: the responder did not answer"})
		}
		return
	}
	sa := check.Result{ID: "IKE-SA-INIT", Title: "IKEv2 responder", Status: check.Info, Evidence: check.EvidenceSASelected}
	switch {
	case cl.accepted():
		sa.Detail = "answers IKE_SA_INIT; from classical proposals it selects " + selection(cl)
		if cl.wantedKE != 0 && cl.wantedKE != classicalKE[0] {
			sa.Detail += " (it asked for " + KEName(cl.wantedKE) + " with INVALID_KE_PAYLOAD first)"
		}
	case cl.refused:
		sa.Detail, sa.Evidence = "answers IKE_SA_INIT, and refuses every classical-only proposal (NO_PROPOSAL_CHOSEN)", check.EvidenceAlert
	default:
		sa.Detail = "answers IKE_SA_INIT (" + errText(cl) + ")"
	}
	rep.Add(sa)
	rep.Add(hybridResult(hy))
	rep.Add(negotiatedResult(mx, hy))
	mode, fallback, posture := decide(cl, hy, mx, pu)
	rep.Add(modeResult(mode, fallback))
	if ranPure {
		rep.Add(pureResult(pu))
	}
	if seen, ok := notifyIn(nIntermediateSupport, hy, mx, cl); ok {
		r := check.Result{ID: "IKE-INTERMEDIATE", Title: "IKE_INTERMEDIATE support (RFC 9242)", Status: check.Info, Evidence: check.EvidenceAdvertised}
		if seen {
			r.Detail = "announced: the responder can run the additional key exchanges of RFC 9370"
		} else {
			r.Detail = "not announced: without IKE_INTERMEDIATE there is no additional key exchange, so no ML-KEM next to the classical one"
		}
		rep.Add(r)
	}
	if seen, ok := notifyIn(nFragmentation, cl, hy, mx); ok {
		r := check.Result{ID: "IKE-FRAGMENTATION", Title: "IKEv2 fragmentation (RFC 7383)", Evidence: check.EvidenceAdvertised}
		switch {
		case seen:
			r.Status, r.Detail = check.Pass, "announced: large IKE_INTERMEDIATE and IKE_AUTH messages (ML-KEM ciphertexts, certificate chains) are fragmented by IKEv2 itself"
		case hy.hybrid():
			r.Status = check.Warn
			r.Detail = "not announced: the ML-KEM exchange and IKE_AUTH then rely on IP fragmentation, which many networks drop"
			r.Fix = "Enable IKEv2 fragmentation (strongSwan: fragmentation = yes, the default)."
		default:
			r.Status, r.Detail = check.Info, "not announced: large messages rely on IP fragmentation"
		}
		rep.Add(r)
	}
	if cl.accepted() {
		r := check.Result{ID: "IKE-PPK", Title: "Post-quantum preshared keys (RFC 8784 USE_PPK)", Status: check.Info, Evidence: check.EvidenceAdvertised}
		if _, ok := cl.resp.notifies[nUsePPK]; ok {
			r.Detail = "the responder answered USE_PPK: it can mix a preshared post-quantum key into the IKE and Child SA keys (whether a PPK is configured for a given peer is not visible here)"
		} else {
			r.Detail = "no USE_PPK in the answer: RFC 8784 preshared keys are not offered to this initiator"
		}
		rep.Add(r)
	}
	if o.Require != "" {
		rep.Add(requireResult(o.Require, cl, mx, cn))
	}
	rep.Mode, rep.Fallback, rep.Posture = mode, fallback, posture
	answered, silent := 0, 0
	for _, oc := range out {
		if oc.answered {
			answered++
		} else if oc.err != nil {
			silent++
		}
	}
	if answered > 0 && silent > 0 {
		rep.Note("The responder answered some IKE_SA_INIT requests and not others: it may cap half-open IKE SAs per address " +
			"(strongSwan: 5 by default, each kept about 30 seconds). Wait half a minute and probe again.")
	}
	rep.Note("Only IKE_SA_INIT is exchanged: the ML-KEM bytes (IKE_INTERMEDIATE) and authentication (IKE_AUTH) never happen, so the results show what the responder selects, not a completed key exchange.")
}
