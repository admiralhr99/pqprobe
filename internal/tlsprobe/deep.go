package tlsprobe

import (
	"errors"
	"fmt"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// The probes in this file send ClientHello messages crypto/tls cannot: pure
// ML-KEM groups, chosen key shares or none, ML-DSA-only signature algorithms,
// padded hellos and pre-TLS-1.2 versions. Their results follow the same rule as
// the rest of the tool: a refusal counts only when the server demonstrably speaks
// TLS 1.3 (some handshake completed), and timeouts or resets are "unknown".

// padTarget is the size a padded classical ClientHello is brought to: larger
// than the hybrid ClientHello a modern client sends (about 1.5 KB).
const padTarget = 1900

// splitRecordBytes is the maximum TLS record payload used by TLS-SPLIT-CH:
// a 1900-byte ClientHello splits across four TLS handshake records.
const splitRecordBytes = 512

// Names of the raw probes in the runner.
const (
	rawPure768   = "pure768"
	rawPure1024  = "pure1024"
	rawPure512   = "pure512"
	rawKyber     = "kyber-draft"
	rawMLDSA     = "mldsa"
	rawCertComp  = "cert-compression"
	rawPrefA     = "pref-hybrid-first"
	rawPrefB     = "pref-x25519-first"
	rawHRR       = "hrr-upgrade"
	rawHRRForced = "hrr-forced"
	rawBigCH     = "big-clienthello"
	rawSplitCH   = "split-clienthello"
	rawFallback  = "classical-fallback"
)

// prefFix is the configuration side of a group-preference finding.
const prefFix = "OpenSSL: Groups = X25519MLKEM768:X25519:secp384r1. nginx: ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1. " +
	"Go: leave tls.Config.CurvePreferences unset, or include X25519MLKEM768 in it (Go ranks the hybrid first itself)."

var classicalGroups = []uint16{rawtls.GroupX25519, rawtls.GroupSecp256r1, rawtls.GroupSecp384r1, rawtls.GroupSecp521r1}

func single(g uint16) rawtls.Hello { return rawtls.Hello{Groups: []uint16{g}, Shares: []uint16{g}} }

func (ro rawOutcome) answered() bool { return ro.out != nil && ro.out.Answered() }

func (ro rawOutcome) refused() bool {
	return ro.out != nil && ro.out.Alert != nil && ro.out.Alert.Refuses()
}

// completed reports a TLS 1.3 handshake whose server Finished verified.
func (ro rawOutcome) completed() bool {
	return ro.out != nil && ro.out.TLS13() && ro.out.KeyExchangeOK
}

// accepted reports a completed handshake on group g.
func (ro rawOutcome) accepted(g uint16) bool { return ro.completed() && ro.out.Group == g }

// rawText is what the report shows as the raw error of a raw probe.
func rawText(ro rawOutcome) string {
	var parts []string
	if ro.err != nil && !errorsIsSkipped(ro.err) {
		parts = append(parts, ro.err.Error())
	}
	if o := ro.out; o != nil {
		if o.Alert != nil {
			parts = append(parts, "alert "+o.Alert.String())
		}
		if o.Violation != "" {
			parts = append(parts, "protocol violation: "+o.Violation)
		}
		if o.ShareErr != "" {
			parts = append(parts, "key share: "+o.ShareErr)
		}
		if o.FinishedErr != "" {
			parts = append(parts, "finished: "+o.FinishedErr)
		}
	}
	return strings.Join(parts, "; ")
}

func errorsIsSkipped(err error) bool { return errors.Is(err, errSkipped) }

func joinRaw(parts ...string) string {
	var keep []string
	for _, p := range parts {
		if p != "" {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, " | ")
}

// chosen returns the group the server picked in a probe that did not follow a
// HelloRetryRequest: the ServerHello group, or the one a HelloRetryRequest asked for.
func chosen(o *rawtls.Outcome) (group uint16, ok bool) {
	switch {
	case o == nil:
		return 0, false
	case o.HRR:
		return o.HRRGroup, true
	case o.TLS13() && o.Group != 0:
		return o.Group, true
	}
	return 0, false
}

func inconclusive(res check.Result, raw string) check.Result {
	res.Status, res.Evidence = check.Unknown, ""
	res.Detail = "inconclusive (timeout, reset, no TLS reply, an unexpected answer, or an alert that cannot be attributed because no handshake of this kind completed on this server); not counted as a finding"
	res.Raw = raw
	return res
}

// pureResult reports a pure ML-KEM group (no classical component).
func pureResult(id string, g uint16, ro rawOutcome, tls13Seen, tls12Only bool) check.Result {
	name := rawtls.GroupName(g)
	res := check.Result{ID: id, Title: name + " pure post-quantum group", Raw: rawText(ro)}
	o := ro.out
	switch {
	case tls12Only:
		res.Status, res.Evidence, res.Raw = check.Info, check.EvidenceDerived, ""
		res.Detail = "not supported: the server has no TLS 1.3 (its highest version is older)"
	case ro.accepted(g):
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "accepted: the server Finished verified, so both sides derived the same secret from the " +
			fmt.Sprintf("%d-byte share", o.ShareLen)
	case o != nil && o.TLS13() && o.Group == g && o.ShareErr == "" && rawtls.ProbeOnly(g):
		res.Status, res.Evidence = check.Pass, check.EvidenceKeyShare
		res.Detail = fmt.Sprintf("accepted: the server selected the group and answered with a well-formed %d-byte share. "+
			"pqprobe has no private key for this group (Go has no ML-KEM-512), so the handshake was stopped at the ServerHello "+
			"and the server Finished was not verified", o.ShareLen)
	case o != nil && o.TLS13() && o.Group == g:
		res.Status, res.Evidence = check.Warn, check.EvidenceKeyShare
		res.Detail = "the server selected the group but the exchange did not verify: " + joinRaw(o.ShareErr, o.FinishedErr, o.Violation)
		res.Fix = "The server's ML-KEM implementation or group codepoint handling looks broken; compare with openssl s_server -groups " + name + "."
	case ro.refused() && tls13Seen:
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = "not supported (optional; hybrid groups are the deployed standard, pure ML-KEM is the newer, rarely enabled option)"
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// kyberDraftResult reports the obsolete X25519Kyber768Draft00 group (0x6399), the
// pre-standard hybrid browsers offered before X25519MLKEM768. The probe sends a
// share with no private key behind it and stops at the ServerHello, so acceptance
// rests on the server selecting the group and sending a share of the right size.
// The result is informational: current clients do not use the group.
func kyberDraftResult(ro rawOutcome, tls13Seen, tls12Only bool) check.Result {
	g := rawtls.GroupX25519Kyber768Draft00
	res := check.Result{ID: "TLS-KEX-KYBER-DRAFT", Title: rawtls.GroupName(g) + " (obsolete pre-standard hybrid group)", Raw: rawText(ro)}
	o := ro.out
	switch {
	case tls12Only:
		res.Status, res.Evidence, res.Raw = check.Info, check.EvidenceDerived, ""
		res.Detail = "not supported: the server has no TLS 1.3 (its highest version is older)"
	case o != nil && o.TLS13() && o.Group == g && o.ShareErr == "":
		res.Status, res.Evidence = check.Info, check.EvidenceKeyShare
		res.Detail = fmt.Sprintf("accepted: the server selected the obsolete draft group and answered with a well-formed %d-byte share; "+
			"the handshake was stopped at the ServerHello, so the exchange itself was not verified", o.ShareLen)
		res.Fix = "Enable X25519MLKEM768 and take X25519Kyber768Draft00 out of the server's group list: browsers moved to X25519MLKEM768, " +
			"and the draft is not compatible with the final ML-KEM."
	case o != nil && o.TLS13() && o.Group == g:
		res.Status, res.Evidence = check.Warn, check.EvidenceKeyShare
		res.Detail = "the server selected the obsolete draft group but its share is malformed: " + joinRaw(o.ShareErr, o.Violation)
		res.Fix = "Take X25519Kyber768Draft00 out of the server's group list; the draft is obsolete and this server's implementation of it looks broken."
	case ro.refused() && tls13Seen:
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = "not supported (the draft is obsolete, so there is nothing to do)"
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// prefResult compares two hellos that list the same two groups, with a key
// share for each, in opposite order. Equal answers mean the server ranks the
// groups itself; different answers mean it follows the client.
func prefResult(hy uint16, a, b rawOutcome) check.Result {
	hn := rawtls.GroupName(hy)
	res := check.Result{ID: "TLS-GROUP-PREF", Title: "Group preference when a client offers " + hn + " and x25519",
		Raw: joinRaw(rawText(a), rawText(b)), Evidence: check.EvidenceKeyShare}
	ga, oka := chosen(a.out)
	gb, okb := chosen(b.out)
	x := rawtls.GroupX25519
	fix := "Rank " + hn + " before X25519 in the server's group preference. " + prefFix
	switch {
	case !oka || !okb:
		return inconclusive(res, res.Raw)
	case ga == hy && gb == hy:
		res.Status = check.Pass
		res.Detail = hn + " is chosen whichever order the client lists the groups: the server ranks it above x25519"
	case ga == x && gb == x:
		res.Status, res.Fix = check.Warn, fix
		res.Detail = "x25519 is chosen even when the client lists " + hn + " first: the server ranks classical groups above the hybrid"
	case ga == hy && gb == x:
		res.Status = check.Info
		res.Detail = "the server follows the client's order: clients that list " + hn + " first (browsers do) get it, clients that list x25519 first stay classical"
	case ga == x && gb == hy:
		res.Status, res.Fix = check.Warn, fix
		res.Detail = "a client that lists " + hn + " first is given x25519 and one that lists x25519 first gets the hybrid: the server picks the group the client lists last"
	default:
		return inconclusive(res, res.Raw)
	}
	return res
}

// hrrResult covers a client that lists the hybrid group but sends only an
// x25519 share: does the server ask for the hybrid with a HelloRetryRequest?
func hrrResult(hy uint16, ro rawOutcome) check.Result {
	hn := rawtls.GroupName(hy)
	res := check.Result{ID: "TLS-HRR", Title: "HelloRetryRequest upgrade to " + hn + " (client lists it but sends only an x25519 share)", Raw: rawText(ro)}
	o := ro.out
	switch {
	case o != nil && o.HRR && o.HRRGroup == hy && o.KeyExchangeOK && o.Group == hy:
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "the server asked for " + hn + " in a HelloRetryRequest and the retried handshake completed"
	case o != nil && o.HRR && o.HRRGroup == hy:
		res.Status, res.Evidence = check.Warn, check.EvidenceHRR
		res.Detail = "the server asked for " + hn + " in a HelloRetryRequest but the retried handshake did not complete: " + rawText(ro)
		res.Fix = "Check the server's HelloRetryRequest handling: a client without a hybrid share cannot reach the hybrid group. Compare with openssl s_server."
	case o != nil && o.HRR:
		res.Status, res.Evidence = check.Info, check.EvidenceHRR
		res.Detail = "the server answered with a HelloRetryRequest for " + rawtls.GroupName(o.HRRGroup) + ", not for " + hn
	case o != nil && o.TLS13() && o.Group == rawtls.GroupX25519:
		res.Status, res.Evidence = check.Info, check.EvidenceKeyShare
		res.Detail = "the server used the offered x25519 share and never asked for " + hn +
			": a client that lists the hybrid but sends only an x25519 share stays classical"
		res.Fix = "If the server is meant to prefer " + hn + " (a higher tuple in its group list), check for CVE-2026-2673: OpenSSL 3.5.0 to 3.5.5 and " +
			"3.6.0 to 3.6.1 lose the tuple structure of a group list that starts from DEFAULT and then edits it, so they never send the " +
			"HelloRetryRequest. Upgrade to 3.5.6 or 3.6.2, or write the group list out in full."
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// hrrForcedResult sends no key share at all, so only a HelloRetryRequest can
// move the handshake forward.
func hrrForcedResult(hy uint16, ro rawOutcome) check.Result {
	hn := rawtls.GroupName(hy)
	res := check.Result{ID: "TLS-HRR-FORCED", Title: "Forced HelloRetryRequest (client lists only " + hn + " and sends no key share)", Raw: rawText(ro)}
	o := ro.out
	switch {
	case o != nil && o.HRR && o.HRRGroup == hy && o.KeyExchangeOK && o.Group == hy:
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "the server sent a HelloRetryRequest and the retried handshake completed"
	case o != nil && o.HRR && o.HRRGroup == hy:
		res.Status, res.Evidence = check.Warn, check.EvidenceHRR
		res.Detail = "the server sent a HelloRetryRequest but the retried handshake did not complete: " + rawText(ro)
		res.Fix = "The server accepts " + hn + " when a share is sent but fails after retrying: check its HelloRetryRequest handling."
	case ro.refused():
		res.Status, res.Evidence = check.Warn, check.EvidenceAlert
		res.Detail = "the server refused a hello that lists " + hn + " without a key share, although it accepts the group when a share is sent: HelloRetryRequest is not supported"
		res.Fix = "Enable HelloRetryRequest handling: clients that do not pre-send a hybrid share cannot reach " + hn + " otherwise."
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// MLDSAAuthPrefix starts the detail of a passing TLS-MLDSA result and is
// followed by the signature scheme's name. The CBOM writer reads it.
const MLDSAAuthPrefix = "the server authenticated with "

// mldsaResult reports whether the server can authenticate with ML-DSA.
func mldsaResult(ro rawOutcome, tls13Seen, tls12Only bool) check.Result {
	res := check.Result{ID: "TLS-MLDSA", Title: "ML-DSA certificate authentication (client accepts only ML-DSA signatures)", Raw: rawText(ro)}
	o := ro.out
	switch {
	case tls12Only:
		res.Status, res.Evidence, res.Raw = check.Info, check.EvidenceDerived, ""
		res.Detail = "no ML-DSA certificate: the server has no TLS 1.3, and ML-DSA authentication needs it"
	case ro.completed() && rawtls.SigIsPQ(o.SigScheme) && o.SigCheck == rawtls.SigCheckFailed:
		res.Status, res.Evidence = check.Warn, check.EvidenceHandshake
		res.Detail = "the server signed CertificateVerify with " + rawtls.SigName(o.SigScheme) +
			", but the signature does not verify with its certificate's key (" + o.SigCheckErr + "): a broken server, or something between pqprobe and the server"
		res.Fix = "Check the server's ML-DSA certificate and key pair; compare with openssl s_client -sigalgs mldsa65 from another network."
	case ro.completed() && rawtls.SigIsPQ(o.SigScheme):
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = MLDSAAuthPrefix + rawtls.SigName(o.SigScheme) + " (post-quantum signature)"
		if o.SigCheck == rawtls.SigCheckVerified {
			res.Detail += "; the CertificateVerify signature verified with the certificate's ML-DSA key"
		} else {
			res.Detail += "; the CertificateVerify signature was not verified (" + o.SigCheckErr + ")"
		}
		if len(o.Chain) > 0 {
			res.Detail += "; chain: " + certinfo.Analyze(o.Chain, certinfo.Options{}).Describe()
		}
	case ro.completed():
		res.Status, res.Evidence = check.Info, check.EvidenceHandshake
		res.Detail = "the server completed the handshake although the client accepts only ML-DSA signatures, and signed with " + rawtls.SigName(o.SigScheme)
	case ro.refused() && tls13Seen:
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = "no ML-DSA certificate: the server refused a client that accepts only ML-DSA signatures (expected today; PQ certificates are not deployed on the public web yet)"
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// largeCHResult compares a small classical hello (the control), the same
// classical hello padded past hybrid size, and the hybrid probe. Only one
// property differs between the first two, so a failure of the padded one is
// about size, not about post-quantum groups.
func largeCHResult(baseline bool, big rawOutcome, hy outcome, hyRan bool) check.Result {
	res := check.Result{ID: "TLS-LARGE-CH", Title: "Large ClientHello (hybrid-sized) handling", Evidence: check.EvidenceComparison, Raw: rawText(big)}
	size := 0
	if big.out != nil {
		size = big.out.CHBytes
	}
	_, answered := chosen(big.out)
	silent := !big.answered() && big.err != nil && transient(big.err)
	if size == 0 {
		size = padTarget
	}
	switch {
	case !baseline:
		res.Status, res.Evidence = check.Unknown, ""
		res.Detail = "no baseline: no small classical ClientHello was answered, so size cannot be compared"
	case answered:
		res.Status = check.Pass
		res.Detail = fmt.Sprintf("a classical ClientHello padded to %d bytes was answered", size)
		if hyRan && hy.err != nil && transient(hy.err) {
			res.Status = check.Info
			res.Detail += ", so size does not explain the failed hybrid probe: look at the hybrid handling itself"
		}
	case silent:
		res.Status = check.Warn
		res.Detail = fmt.Sprintf("a classical ClientHello padded to %d bytes got no TLS answer (%s) while the small control completed: "+
			"the server or a device in front of it fails on ClientHello messages as large as a hybrid one, so hybrid key exchange fails for clients behind the same path",
			size, big.err)
		res.Fix = "Find the device that mishandles large or fragmented ClientHello messages (some load balancers and TLS-inspecting firewalls read only the first TCP segment) and update or reconfigure it."
	case big.refused():
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = "the server answered a padded ClientHello with an alert, so a size problem cannot be separated from a policy refusal"
	default:
		res.Status, res.Evidence, res.Detail = check.Unknown, "", "inconclusive"
	}
	return res
}

// splitCHResult compares the padded classical ClientHello of TLS-LARGE-CH with
// the same hello split across splitRecordBytes-byte TLS handshake records, which
// RFC 8446 section 5.1 allows. Only the record boundaries differ, so the unsplit
// hello is the control. Clients send today's hybrid ClientHellos in one record,
// so this does not explain a failed hybrid probe; it shows whether a hello that
// spans records, as any ClientHello over 16 KB must, gets through this path.
func splitCHResult(big, split rawOutcome) check.Result {
	res := check.Result{ID: "TLS-SPLIT-CH", Title: "ClientHello split across TLS records", Evidence: check.EvidenceComparison, Raw: rawText(split)}
	size := padTarget
	if split.out != nil && split.out.CHBytes > 0 {
		size = split.out.CHBytes
	}
	_, bigAnswered := chosen(big.out)
	_, answered := chosen(split.out)
	silent := !split.answered() && split.err != nil && transient(split.err)
	const fix = "Find the device that cannot reassemble a ClientHello spanning several TLS records (some firewalls, load balancers and TLS parsers read only the first record) and update or reconfigure it."
	switch {
	case !bigAnswered && answered:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("a %d-byte ClientHello split across %d-byte TLS records was answered although the same hello in one record was not: "+
			"the path drops large records, not ClientHellos that span records (see TLS-LARGE-CH)", size, splitRecordBytes)
	case !bigAnswered:
		res.Status, res.Evidence = check.Unknown, ""
		res.Detail = "no control: the same ClientHello in one record was not answered (see TLS-LARGE-CH), so record splitting cannot be judged"
	case answered:
		res.Status = check.Pass
		res.Detail = fmt.Sprintf("a %d-byte classical ClientHello split across %d-byte TLS records was answered, as the same hello in one record was", size, splitRecordBytes)
	case silent:
		res.Status = check.Warn
		res.Detail = fmt.Sprintf("a %d-byte classical ClientHello split across %d-byte TLS records got no TLS answer (%s), while the same hello in one record was answered: "+
			"the server or a device in front of it cannot reassemble a ClientHello that spans TLS records, so a ClientHello over 16 KB, which has to, would fail on this path",
			size, splitRecordBytes, split.err)
		res.Fix = fix
	case split.out != nil && split.out.Alert != nil:
		// Any alert counts, not only a refusal: the unsplit hello is the same
		// message, so the record boundaries are the only thing it can be about.
		res.Status = check.Warn
		res.Detail = fmt.Sprintf("the server answered a %d-byte ClientHello split across %d-byte TLS records with %s, but the same hello in one record with a ServerHello: "+
			"its TLS stack does not reassemble a ClientHello across records, which RFC 8446 section 5.1 requires", size, splitRecordBytes, split.out.Alert)
		res.Fix = fix
	default:
		res.Status, res.Evidence, res.Detail = check.Unknown, "", "inconclusive"
	}
	return res
}

// legacyVerdict classifies the answer to a pre-TLS-1.2 hello. Neither value
// set means inconclusive: a timeout or reset is not a refusal.
func legacyVerdict(lo legacyOutcome) (accepted, refused bool) {
	o := lo.out
	switch {
	case o == nil:
		return false, false
	case o.Accepted:
		return true, false
	case o.Alert != nil && (o.Alert.Desc == 70 || o.Alert.Refuses()):
		return false, true
	case o.ServerVersion != 0:
		return false, true
	}
	return false, false
}

// legacyResult reports whether a pre-TLS-1.2 version is accepted.
func legacyResult(id string, version uint16, lo legacyOutcome) check.Result {
	name := rawtls.VersionName(version)
	res := check.Result{ID: id, Title: name + " accepted", Raw: errText(lo.err)}
	if errorsIsSkipped(lo.err) {
		res.Raw = ""
	}
	o := lo.out
	accepted, refused := legacyVerdict(lo)
	switch {
	case accepted:
		res.Evidence = check.EvidenceServerHello
		res.Fix = "Disable it: nginx ssl_protocols TLSv1.2 TLSv1.3; Apache SSLProtocol -all +TLSv1.2 +TLSv1.3; OpenSSL config MinProtocol = TLSv1.2."
		if version == rawtls.VersionSSL30 {
			res.Status = check.Fail
			res.Detail = "the server answered an SSL 3.0 hello with an SSL 3.0 ServerHello; SSL 3.0 is broken (POODLE) and prohibited by RFC 7568"
		} else {
			res.Status = check.Warn
			res.Detail = "the server answered a " + name + " hello with a " + name + " ServerHello; RFC 8996 deprecates it, and it only ever offers classical key exchange"
		}
	case refused && o.Alert != nil:
		res.Status, res.Evidence = check.Pass, check.EvidenceAlert
		res.Detail = "refused with alert " + o.Alert.String()
		res.Raw = ""
	case refused:
		res.Status, res.Evidence = check.Pass, check.EvidenceServerHello
		res.Detail = "the server answered a " + name + " hello with " + rawtls.VersionName(o.ServerVersion) + ", so " + name + " is not accepted"
	case errorsIsSkipped(lo.err):
		res.Status, res.Detail = check.Unknown, "not probed"
	default:
		res.Status, res.Detail = check.Unknown, "inconclusive (timeout, reset or no TLS reply); not counted as refused"
	}
	if version == rawtls.VersionSSL30 && (accepted || refused) {
		res.Detail += "; an SSL 3.0 hello carries no server name, so on a server with several virtual hosts this is the default host's answer"
	}
	return res
}

// classicalVerdict reads the raw probe that offers only classical groups.
func classicalVerdict(ro rawOutcome) (accepted, refused bool) {
	if g, ok := chosen(ro.out); ok && rawtls.LookupGroup(g).Class == rawtls.ClassClassical {
		return true, false
	}
	return false, ro.refused()
}

// certCompResult reports whether the server uses RFC 8879 TLS 1.3 certificate
// compression (brotli, zstd or zlib), which helps keep large ML-DSA certificate
// chains from triggering extra round trips or middlebox fragmentation.
func certCompResult(ro rawOutcome, tls13Seen, tls12Only bool) check.Result {
	res := check.Result{ID: "TLS-CERT-COMPRESSION", Title: "TLS 1.3 certificate compression (RFC 8879)", Raw: rawText(ro)}
	o := ro.out
	switch {
	case tls12Only:
		res.Status, res.Evidence, res.Raw = check.Info, check.EvidenceDerived, ""
		res.Detail = "not applicable: certificate compression requires TLS 1.3"
	case ro.completed() && o.CertCompression != 0:
		res.Status, res.Evidence = check.Pass, check.EvidenceHandshake
		res.Detail = "supported: server compressed its certificate message with " + rawtls.CertCompName(o.CertCompression) + " (helps keep large post-quantum chains compact)"
	case ro.completed():
		res.Status, res.Evidence = check.Info, check.EvidenceHandshake
		res.Detail = "not used: server sent an uncompressed Certificate message (advisory; RFC 8879 compression reduces the size of large post-quantum certificate chains)"
		res.Fix = "Enable TLS 1.3 certificate compression (brotli or zstd) where your TLS stack supports RFC 8879."
	case ro.refused() && tls13Seen:
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = "server refused the compress_certificate extension"
	default:
		return inconclusive(res, rawText(ro))
	}
	return res
}

// quicResult reports whether the target speaks QUIC v1 (HTTP/3) on UDP and
// accepts X25519MLKEM768 over it.
func quicResult(qo quicOutcome) check.Result {
	res := check.Result{ID: "TLS-QUIC-PQ", Title: "QUIC v1 (HTTP/3) post-quantum key exchange"}
	hy := qo.hybrid
	retryNote := ""
	if hy != nil && hy.Retried {
		retryNote = " (after QUIC Retry)"
	}
	switch {
	case hy != nil && hy.Answered && hy.HRR && hy.HRRGroup == rawtls.GroupX25519MLKEM768:
		res.Status, res.Evidence = check.Pass, check.EvidenceHRR
		res.Detail = "QUIC v1 (HTTP/3) server requested X25519MLKEM768 via HelloRetryRequest" + retryNote
	case hy != nil && hy.Answered && hy.HRR:
		res.Status, res.Evidence = check.Info, check.EvidenceHRR
		res.Detail = fmt.Sprintf("QUIC v1 (HTTP/3) is active, but the server asked for %s in a HelloRetryRequest instead of taking X25519MLKEM768%s",
			rawtls.GroupName(hy.HRRGroup), retryNote)
		res.Fix = "Enable X25519MLKEM768 on the QUIC/HTTP3 listener (nginx/OpenSSL 3.5+, Caddy, Cloudflare, or BoringSSL/quiche)."
	case hy != nil && hy.Answered && hy.Version == 0x0304 && hy.Group == rawtls.GroupX25519MLKEM768 && hy.ShareLen == 1120:
		res.Status, res.Evidence = check.Pass, check.EvidenceKeyShare
		res.Detail = fmt.Sprintf("QUIC v1 (HTTP/3) accepted X25519MLKEM768 (%d-byte server key share)%s", hy.ShareLen, retryNote)
	case hy != nil && hy.Answered && hy.Version == 0x0304 && hy.Group == rawtls.GroupX25519MLKEM768:
		res.Status, res.Evidence = check.Warn, check.EvidenceKeyShare
		res.Detail = fmt.Sprintf("QUIC v1 (HTTP/3) selected X25519MLKEM768 but sent an unexpected %d-byte key share (want 1120)%s", hy.ShareLen, retryNote)
	case hy != nil && hy.Answered && hy.Version == 0x0304 && hy.Group != 0:
		res.Status, res.Evidence = check.Info, check.EvidenceKeyShare
		res.Detail = fmt.Sprintf("QUIC v1 (HTTP/3) is active, but selected %s instead of X25519MLKEM768%s", rawtls.GroupName(hy.Group), retryNote)
		res.Fix = "Enable X25519MLKEM768 on the QUIC/HTTP3 listener (nginx/OpenSSL 3.5+, Caddy, Cloudflare, or BoringSSL/quiche)."
	case hy != nil && hy.VersionNeg:
		res.Status, res.Evidence = check.Info, check.EvidenceServerHello
		res.Detail = "UDP listener answered with QUIC Version Negotiation (QUIC v1 not accepted)"
	case hy != nil && hy.HasAlert:
		res.Status, res.Evidence = check.Info, check.EvidenceAlert
		res.Detail = fmt.Sprintf("QUIC v1 server closed the handshake with TLS alert %d%s", hy.Alert, retryNote)
		res.Raw = hy.CloseReason
	case quicDecisive(qo.classic) && !qo.classic.VersionNeg:
		res.Status, res.Evidence = check.Warn, check.EvidenceComparison
		lost := "got no answer"
		if hy != nil && hy.HasClose {
			lost = fmt.Sprintf("was closed with transport error 0x%x (%s)", hy.CloseCode, hy.CloseReason)
		}
		tries := fmt.Sprintf("%d attempts", qo.hyTries)
		if qo.hyTries == 1 {
			tries = "1 attempt"
		}
		res.Detail = fmt.Sprintf("QUIC v1 (HTTP/3) answered a single-datagram X25519 ClientHello, but the multi-datagram X25519MLKEM768 ClientHello %s in %s: "+
			"something on the path mishandles QUIC Initials that span datagrams (a firewall dropping them, or a NAT giving each datagram another source port)",
			lost, tries)
		res.Fix = "Find the device on the path that drops or re-maps multi-datagram QUIC Initials (browsers send ML-KEM ClientHellos this way) and update or reconfigure it."
		res.Raw = errText(qo.hyErr)
	case hy != nil && hy.HasClose:
		res.Status = check.Unknown
		res.Detail = fmt.Sprintf("QUIC v1 server closed the connection with transport error 0x%x before its ServerHello (%s)%s: no verdict on the key exchange",
			hy.CloseCode, hy.CloseReason, retryNote)
		res.Raw = hy.CloseReason
	default:
		res.Status = check.Info
		res.Detail = "no QUIC v1 (HTTP/3) answer on this UDP port (server may not serve HTTP/3 or UDP is filtered)"
		res.Raw = errText(qo.hyErr)
	}
	return res
}
