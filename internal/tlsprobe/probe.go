package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
	"github.com/admiralhr99/pqprobe/internal/score"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// Probe runs the check set that o.Profile selects against one target.
//
// The probes run in waves so that a dead or non-TLS target costs three
// connections and a server that proves hybrid support is not asked more than
// it needs to be:
//
//  1. the X25519-only control, a default-client handshake and a TLS 1.2 handshake;
//     if none gets a TLS answer the rest is skipped and everything is unknown;
//  2. the individual hybrid groups, static RSA key exchange, pure ML-KEM,
//     TLS 1.0/1.1 and (thorough) pure ML-KEM-1024 and -512, the obsolete Kyber
//     draft, ML-DSA and SSL 3.0;
//  3. only when a hybrid group was accepted: group preference and
//     HelloRetryRequest; and the large-ClientHello comparison, always in the
//     thorough profile and otherwise only when a hybrid probe failed without an
//     answer while the control passed.
//
// With o.StartTLS every connection first runs the in-band upgrade of that
// protocol. A server that shows it does not offer the upgrade is reported as
// plaintext (TLS-STARTTLS fails, posture classical) after the first wave.
func Probe(ctx context.Context, o Options) *check.Report {
	o = o.normalized()
	rep := check.New("tls", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	rep.IP = o.IP
	rep.Auth = check.AuthUnknown
	if o.StartTLS != "" {
		rep.StartTLS = string(o.StartTLS)
		if _, err := starttls.Parse(string(o.StartTLS)); err != nil {
			rep.Add(check.Result{ID: starttlsID, Title: "STARTTLS upgrade", Status: check.Unknown, Detail: err.Error()})
			return rep
		}
	}
	if o.Tunnel != "" {
		rep.StartTLS = o.Tunnel
	}
	if o.SNI != "" {
		rep.Note("SNI override: " + o.SNI)
	}
	if o.Profile == ProfileQuick {
		rep.Note("profile quick: secondary hybrid groups, static RSA key exchange and the raw-handshake probes were not run")
	}
	r := newRunner(ctx, o)
	r.phase1()
	if o.StartTLS != "" {
		if se, refused := r.startTLSRefused(); refused {
			return refusedReport(rep, o, se)
		}
	}
	if r.answered() {
		r.phase2()
		r.phase3()
	} else {
		rep.Note("none of the first three handshakes got a TLS answer (unreachable, filtered or not TLS): the remaining probes were skipped")
	}
	assemble(r, rep)
	if o.StartTLS != "" {
		rep.Results = append([]check.Result{r.starttlsResult()}, rep.Results...)
	}
	return rep
}

func kexKey(g group) string { return "kex:" + g.id }

func (r *runner) quick() bool    { return r.o.Profile == ProfileQuick }
func (r *runner) thorough() bool { return r.o.Profile == ProfileThorough }

// tlsSpoke reports whether err shows the peer speaks TLS: it sent an alert or
// a TLS-level version error. Timeouts, resets, EOF and non-TLS bytes do not.
func tlsSpoke(err error) bool {
	if err == nil {
		return false
	}
	if rejected(err) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "remote error: tls:") ||
		strings.Contains(msg, "protocol version not supported") ||
		strings.Contains(msg, "server selected unsupported protocol version")
}

func (r *runner) phase1() {
	r.goHS("ctrl", []tls.CurveID{tls.X25519}, tls.VersionTLS13, tls.VersionTLS13, nil)
	r.goHS("neg", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13, tls.VersionTLS13, nil)
	r.goHS("t12", nil, tls.VersionTLS12, tls.VersionTLS12, nil)
	r.wait()
}

// answered reports whether any phase-1 probe got a TLS answer.
func (r *runner) answered() bool {
	for _, name := range []string{"ctrl", "neg", "t12"} {
		oc, _ := r.goOut(name)
		if oc.state != nil || tlsSpoke(oc.err) {
			return true
		}
	}
	return false
}

func (r *runner) phase2() {
	ctrl, _ := r.goOut("ctrl")
	neg, _ := r.goOut("neg")
	verify := rawtls.Options{VerifyFinished: true}
	x25519 := []uint16{rawtls.GroupX25519}

	if r.quick() {
		// A default client that already got X25519MLKEM768 has proven it.
		if neg.state == nil || neg.state.CurveID != tls.X25519MLKEM768 {
			g := Hybrids[0]
			r.goHS(kexKey(g), []tls.CurveID{g.curve}, tls.VersionTLS13, tls.VersionTLS13, nil)
		}
	} else {
		for _, g := range Hybrids {
			r.goHS(kexKey(g), []tls.CurveID{g.curve}, tls.VersionTLS13, tls.VersionTLS13, nil)
		}
		r.goHS("rsa", nil, tls.VersionTLS12, tls.VersionTLS12, rsaKexSuites)
		r.goHS(des3Key, nil, tls.VersionTLS10, tls.VersionTLS12, des3Suites)
		r.p384Probes(verify)
		r.rawHS(rawPure768, single(rawtls.GroupMLKEM768), verify)
		r.legacyHS("v10", rawtls.VersionTLS10)
		r.legacyHS("v11", rawtls.VersionTLS11)
		if r.thorough() {
			r.rawHS(rawPure1024, single(rawtls.GroupMLKEM1024), verify)
			// ML-KEM-512 and the Kyber draft have no key pair behind their shares:
			// these probes end at the ServerHello and never verify a Finished.
			r.rawHS(rawPure512, single(rawtls.GroupMLKEM512), rawtls.Options{})
			r.rawHS(rawKyber, single(rawtls.GroupX25519Kyber768Draft00), rawtls.Options{})
			r.rawHS(rawMLDSA, rawtls.Hello{Groups: x25519, Shares: x25519, SigAlgs: rawtls.MLDSASigAlgs}, verify)
			r.rawHS(rawCertComp, rawtls.Hello{Groups: x25519, Shares: x25519, CompressCertAlgs: []uint16{rawtls.CertCompBrotli, rawtls.CertCompZstd, rawtls.CertCompZlib}}, verify)
			r.legacyHS("ssl3", rawtls.VersionSSL30)
			if r.o.directUDP() {
				r.quicHS()
			}
		}
	}
	if r.o.Require == RequireCNSA2 {
		r.cnsa2Probes(verify)
	}
	// An alert to the X25519-only control may only mean the server lacks X25519;
	// a client offering every classical group tells the two apart.
	if rejected(ctrl.err) {
		r.rawHS(rawFallback, rawtls.Hello{Groups: classicalGroups, Shares: x25519}, rawtls.Options{})
	}
	r.wait()
}

// firstHybrid returns the first accepted hybrid group.
func (r *runner) firstHybrid() (uint16, bool) {
	neg, _ := r.goOut("neg")
	for _, g := range Hybrids {
		oc, ran := r.goOut(kexKey(g))
		if !ran {
			oc = neg
		}
		if oc.state != nil && oc.state.CurveID == g.curve {
			return uint16(g.curve), true
		}
	}
	return 0, false
}

// largeCHSuspected is true when the small classical control completed while an
// ML-KEM-768 hybrid probe failed without any answer: the symptom of a device
// that drops large ClientHello messages. SecP384r1MLKEM1024 is excluded because
// its ~2 KB ClientHello is larger than padTarget (1900 bytes), so a pass on the
// padded hello says nothing about it.
func (r *runner) largeCHSuspected() bool {
	if _, ok := r.smallBaseline(); !ok {
		return false
	}
	for _, g := range Hybrids {
		if g.curve == tls.SecP384r1MLKEM1024 {
			continue
		}
		if oc, ran := r.goOut(kexKey(g)); ran && oc.err != nil && !tlsSpoke(oc.err) && transient(oc.err) {
			return true
		}
	}
	return false
}

func (r *runner) phase3() {
	x := rawtls.GroupX25519
	if hy, ok := r.firstHybrid(); ok && !r.quick() {
		pair := func(order ...uint16) rawtls.Hello { return rawtls.Hello{Groups: order, Shares: order} }
		r.rawHS(rawPrefA, pair(hy, x), rawtls.Options{})
		r.rawHS(rawPrefB, pair(x, hy), rawtls.Options{})
		retry := rawtls.Options{FollowHRR: true, VerifyFinished: true}
		r.rawHS(rawHRR, rawtls.Hello{Groups: []uint16{hy, x}, Shares: []uint16{x}}, retry)
		if r.thorough() {
			r.rawHS(rawHRRForced, rawtls.Hello{Groups: []uint16{hy}}, retry)
			r.rawHS(rawEKCheck, ekCheckHello(hy), rawtls.Options{})
		}
	}
	if r.thorough() || r.largeCHSuspected() {
		h, _ := r.smallBaseline()
		h.PadTo = padTarget
		r.rawHS(rawBigCH, h, rawtls.Options{})
		if r.thorough() {
			// The same hello again, split across records: only the record
			// boundaries differ from the unsplit one.
			hSplit := h
			hSplit.MaxRecordBytes = splitRecordBytes
			r.rawHS(rawSplitCH, hSplit, rawtls.Options{})
		}
	}
	r.wait()
}

// smallBaseline is the small classical ClientHello the server answered, which
// the padded hello copies so that only the size differs: the X25519-only
// control, or, for a server without X25519, the hello offering every
// classical group (X25519 share, so the server may ask for another).
func (r *runner) smallBaseline() (rawtls.Hello, bool) {
	x := []uint16{rawtls.GroupX25519}
	if ctrl, _ := r.goOut("ctrl"); ctrl.state != nil {
		return rawtls.Hello{Groups: x, Shares: x}, true
	}
	if fb, ran := r.rawOut(rawFallback); ran && fb.answered() {
		return rawtls.Hello{Groups: classicalGroups, Shares: x}, true
	}
	return rawtls.Hello{Groups: x, Shares: x}, false
}

// kexOutcome returns the outcome of the probe for one hybrid group. A default
// client that negotiated the group already proved it, whatever the profile.
func (r *runner) kexOutcome(g group, neg outcome) outcome {
	if oc, ran := r.goOut(kexKey(g)); ran {
		return oc
	}
	if neg.state != nil && neg.state.CurveID == g.curve {
		return neg
	}
	return outcome{err: errSkipped}
}

// assemble turns the collected outcomes into the report.
func assemble(r *runner, rep *check.Report) {
	o := r.o
	ctrl, _ := r.goOut("ctrl")
	neg, _ := r.goOut("neg")
	t12, _ := r.goOut("t12")
	rsa, rsaRan := r.goOut("rsa")

	groups := Hybrids
	if r.quick() {
		groups = Hybrids[:1]
	}
	kex := make([]outcome, len(groups))
	for i, g := range groups {
		kex[i] = r.kexOutcome(g, neg)
	}

	// The first library handshake that completed TLS 1.3 supplies the certificate.
	var okState *tls.ConnectionState
	cands := append([]outcome{ctrl}, kex...)
	cands = append(cands, neg, t12, rsa)
	for _, oc := range cands {
		if oc.state != nil && oc.state.Version == tls.VersionTLS13 {
			okState = oc.state
			break
		}
	}
	// A raw handshake whose Finished verified is a completed TLS 1.3 handshake too.
	// Only handshakes that offered the usual classical signature algorithms can
	// vouch for the other probes (attrib): an alert to those says something about
	// the key-exchange group only if a hello of that kind was served somewhere.
	// A server that completes only the ML-DSA probe presents no certificate the
	// other hellos can use, so its alerts say nothing about groups.
	rawSeen, mldsaOnly := false, false
	for _, name := range []string{rawPure768, rawPure1024, rawHRR, rawHRRForced} {
		if ro, ran := r.rawOut(name); ran && ro.completed() {
			rawSeen = true
		}
	}
	if ro, ran := r.rawOut(rawMLDSA); ran && ro.completed() {
		mldsaOnly = !rawSeen && okState == nil
		rawSeen = rawSeen || mldsaOnly
	}
	tls13Seen := okState != nil || rawSeen
	attrib := tls13Seen && !mldsaOnly
	if mldsaOnly {
		rep.Note("the server completed a handshake only with a client that accepts ML-DSA signatures: it has no certificate usable with the " +
			"classical signature algorithms the other probes offer, so key-exchange group, mode and fallback results are unknown; " +
			"test the groups with an ML-DSA-capable client")
	}

	// oldMax is the server's highest version when it is shown to be below
	// TLS 1.3: TLS 1.2 when a TLS 1.2 handshake completed and no TLS 1.3 one
	// did, or an older version that a ServerHello named in answer to a newer
	// hello. Hybrid groups need TLS 1.3, so such a server is classical.
	var v11 legacyOutcome
	v11Ran := false
	if lo, ran := r.oldOut("v11"); ran {
		v11, v11Ran = lo, true
	}
	oldMax := highestOld(tls13Seen, t12, []error{ctrl.err, t12.err, neg.err, rsa.err}, v11, v11Ran)
	tls12Only := oldMax != 0
	oldName := rawtls.VersionName(oldMax)
	switch {
	case okState != nil:
		rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Pass,
			Detail: "classical control handshake" + ctrlDetail(ctrl)})
	case rawSeen:
		rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Pass,
			Detail: "TLS 1.3 handshake completed with a raw probe; the crypto/tls handshakes did not complete"})
	case t12.state != nil:
		rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Fail,
			Detail: TLS12OnlyDetail,
			Fix:    "Enable TLS 1.3 on the server."})
	case tls12Only:
		rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Fail, Evidence: check.EvidenceServerHello,
			Detail: "the server's highest version is " + oldName + " (it answered a newer hello with a " + oldName + " ServerHello); hybrid key exchange needs TLS 1.3",
			Fix:    "Enable TLS 1.3 (and TLS 1.2) on the server; RFC 8996 deprecates TLS 1.0 and 1.1."})
	default:
		rep.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Unknown,
			Detail: "no TLS handshake completed (unreachable, filtered or not TLS)",
			Raw:    errText(ctrl.err)})
	}

	anyPass, anyUnknown, cnsa := false, false, false
	var pqGroup uint16
	var accepted []string
	for i, g := range groups {
		oc := kex[i]
		res := check.Result{ID: g.id, Title: g.name + " hybrid group", Raw: errText(oc.err)}
		switch {
		case oc.state != nil && oc.state.CurveID == g.curve:
			res.Status, res.Detail, res.Evidence = check.Pass, "accepted", check.EvidenceHandshake
			anyPass = true
			accepted = append(accepted, g.name)
			if pqGroup == 0 {
				pqGroup = uint16(g.curve)
			}
			if g.curve == tls.SecP384r1MLKEM1024 {
				cnsa = true
			}
		case errors.Is(oc.err, errSkipped):
			res.Status, res.Detail, res.Raw = check.Unknown, "not probed: no TLS answer from the server", ""
			anyUnknown = true
		case tls12Only:
			res.Status, res.Detail, res.Fix, res.Evidence = check.Fail, "requires TLS 1.3, the server's highest version is "+oldName, fixText, check.EvidenceHandshake
			if t12.state == nil {
				res.Evidence = check.EvidenceServerHello
			}
		case !attrib && rejected(oc.err):
			// An alert only counts against a group when the same kind of
			// ClientHello completed a TLS 1.3 handshake elsewhere on this server.
			// Otherwise the alert may be about the template (SNI, ALPN, ...).
			res.Status, res.Detail = check.Unknown, "alert received, but no TLS 1.3 handshake completed with this probe template, so it cannot be attributed to the group"
			anyUnknown = true
		case rejected(oc.err) && g.curve != tls.X25519MLKEM768:
			// Secondary groups are optional: browsers and Go/OpenSSL default to
			// X25519MLKEM768, so rejecting these is only informational.
			res.Status, res.Detail, res.Evidence = check.Info, "not supported (optional; X25519MLKEM768 is the widely deployed group)", check.EvidenceAlert
			if g.curve == tls.SecP384r1MLKEM1024 {
				res.Detail += "; this is the hybrid whose parts (P-384, ML-KEM-1024) both stay inside the NSA 2026-12-02 inventory guidance"
			}
		case rejected(oc.err):
			res.Status, res.Detail, res.Fix, res.Evidence = check.Fail, "server rejected the group with a TLS alert", fixText, check.EvidenceAlert
		default:
			res.Status, res.Detail = check.Unknown, "inconclusive (timeout, reset or unreachable); not counted as missing"
			anyUnknown = true
		}
		rep.Add(res)
	}
	if len(accepted) > 0 && !slices.Contains(accepted, "X25519MLKEM768") {
		// The stack already does hybrids, so "upgrade the TLS stack" is wrong advice.
		if res := rep.Find("TLS-KEX-X25519MLKEM768"); res != nil && res.Status == check.Fail {
			res.Fix = "Enable X25519MLKEM768 next to " + strings.Join(accepted, ", ") +
				": browsers and Go and OpenSSL clients offer only that hybrid by default. On Windows (Schannel) the group list is system-wide: see Get-TlsEccCurve and Enable-TlsEccCurve."
		}
	}

	if okState != nil {
		nsa := nsaAlignment(cnsa, anyPass)
		if r.quick() && !cnsa {
			// SecP384r1MLKEM1024 is not probed in this profile, so neither
			// "only 256-bit hybrids" nor "no hybrid" can be said.
			nsa.Status, nsa.Evidence, nsa.Fix = check.Unknown, "", ""
			nsa.Detail = "not probed in profile quick: SecP384r1MLKEM1024 was not tested (use --profile standard)"
		}
		rep.Add(nsa)
	}
	for _, res := range tls12Results(t12, rsa, okState != nil, oldMax) {
		if res.ID == "TLS-12-RSA-KEX" && !rsaRan && res.Status == check.Unknown {
			if r.quick() {
				continue // not part of the quick profile
			}
			res.Detail, res.Raw = "not probed: no TLS answer from the server", ""
		}
		rep.Add(res)
	}
	if d3, ran := r.goOut(des3Key); ran {
		rep.Add(des3Result(d3))
	}

	negRes, negHybrid := negotiated(neg, accepted)
	if tls12Only && neg.state == nil {
		negRes.Status, negRes.Evidence = check.Info, check.EvidenceServerHello
		negRes.Detail = "no TLS 1.3 handshake: the server's highest version is " + oldName
	}
	rep.Add(negRes)

	// Pure ML-KEM groups: any of them makes the key exchange post-quantum.
	purePass, completedPure := false, false
	var pureResults []check.Result
	for _, p := range []struct {
		id, key string
		group   uint16
	}{
		{"TLS-PURE-MLKEM768", rawPure768, rawtls.GroupMLKEM768},
		{"TLS-PURE-MLKEM1024", rawPure1024, rawtls.GroupMLKEM1024},
		{"TLS-PURE-MLKEM512", rawPure512, rawtls.GroupMLKEM512},
	} {
		ro, ran := r.rawOut(p.key)
		if !ran {
			continue
		}
		res := pureResult(p.id, p.group, ro, attrib, tls12Only)
		if res.Status == check.Pass {
			purePass = true
			completedPure = completedPure || res.Evidence == check.EvidenceHandshake
			if pqGroup == 0 {
				pqGroup = p.group
			}
		}
		pureResults = append(pureResults, res)
	}

	posture := decidePosture(anyPass || purePass, negHybrid, neg.state == nil, tls12Only, tls13Seen, anyUnknown)
	if purePass && !anyPass && !completedPure && posture != check.PostureUnknown {
		rep.Note("The post-quantum rating rests only on a probe-only group (MLKEM512): the server selected it and sent a share of the right size, " +
			"but no handshake with it was completed (evidence server_key_share, not completed_handshake).")
	}
	confirm, confirmRan := r.rawOut(rawFallback)
	fallback, fbDetail := fallbackOf(ctrl, t12, confirm, confirmRan, attrib, tls12Only)
	mode := decideMode(posture, anyPass, purePass, negHybrid, neg.state == nil, fallback)
	rep.Add(modeResult(mode, fallback, fbDetail, tls12Only))

	for _, res := range pureResults {
		rep.Add(res)
	}
	if hy, ok := r.firstHybrid(); ok {
		if a, ran := r.rawOut(rawPrefA); ran {
			b, _ := r.rawOut(rawPrefB)
			rep.Add(prefResult(hy, a, b))
		}
		if ro, ran := r.rawOut(rawHRR); ran {
			rep.Add(hrrResult(hy, ro))
		}
		if ro, ran := r.rawOut(rawHRRForced); ran {
			rep.Add(hrrForcedResult(hy, ro))
		}
		if ro, ran := r.rawOut(rawEKCheck); ran {
			rep.Add(ekCheckResult(hy, ro))
		}
	}
	if one, ran := r.rawOut(rawP384); ran {
		a, _ := r.rawOut(rawClsX25519)
		b, _ := r.rawOut(rawClsP384)
		t12p, t12pRan := r.goOut(goTLS12P384)
		rep.Add(p384Result(one, a, b, t12p, t12pRan, tls13Seen, tls12Only))
	}
	if ro, ran := r.rawOut(rawMLDSA); ran {
		rep.Add(mldsaResult(ro, tls13Seen, tls12Only))
	}
	if ro, ran := r.rawOut(rawCertComp); ran {
		rep.Add(certCompResult(ro, tls13Seen, tls12Only))
	}
	if qo, ran := r.quicOut(); ran {
		rep.Add(quicResult(qo))
	} else if r.thorough() && o.StartTLS == "" && !o.directUDP() {
		rep.Note("QUIC (HTTP/3) probe not run: connections go through a proxy, and UDP would bypass it")
	}
	if ro, ran := r.rawOut(rawKyber); ran {
		rep.Add(kyberDraftResult(ro, attrib, tls12Only))
	}
	if ro, ran := r.rawOut(rawBigCH); ran {
		hy, hyRan := r.goOut(kexKey(Hybrids[0]))
		// Any ML-KEM-768 hybrid that died without a TLS answer is the one to
		// explain. SecP384r1MLKEM1024 is left out: its ClientHello (about 2 KB)
		// is larger than the padded one, so the padded answer says nothing about it.
		for _, g := range Hybrids {
			if g.curve == tls.SecP384r1MLKEM1024 {
				continue
			}
			if oc, ok := r.goOut(kexKey(g)); ok && oc.err != nil && !tlsSpoke(oc.err) && transient(oc.err) {
				hy, hyRan = oc, true
				break
			}
		}
		_, baseline := r.smallBaseline()
		rep.Add(largeCHResult(baseline, ro, hy, hyRan))
	}
	if ro, ran := r.rawOut(rawSplitCH); ran {
		big, _ := r.rawOut(rawBigCH)
		rep.Add(splitCHResult(big, ro))
	}
	for _, l := range []struct {
		id, key string
		version uint16
	}{
		{"TLS-10-ACCEPTED", "v10", rawtls.VersionTLS10},
		{"TLS-11-ACCEPTED", "v11", rawtls.VersionTLS11},
		{"TLS-SSL3-ACCEPTED", "ssl3", rawtls.VersionSSL30},
	} {
		if lo, ran := r.oldOut(l.key); ran {
			rep.Add(legacyResult(l.id, l.version, lo))
		}
	}

	// A TLS 1.2-only server still serves a chain worth rating.
	certState := okState
	if certState == nil {
		certState = t12.state
	}
	var chain *certinfo.Chain
	der := chainDER(certState, r)
	if len(der) > 0 {
		// The name check uses the SNI name (or a DNS host). A bare IP target
		// without --sni is not checked: few certificates list IP addresses, and
		// the server picked its certificate without a name to go on.
		dnsName := o.sni()
		if o.Tunnel != "" {
			dnsName = "" // a tunnel's certificate names the server, not a host name
		}
		chain = certinfo.Analyze(der, certinfo.Options{Verify: !r.quick() || o.Score, Roots: o.Roots, DNSName: dnsName})
	}
	var leaf *x509.Certificate
	if certState != nil {
		rep.Add(certInfo(certState))
		rep.Add(chainP256(certState, trustAnchor(certState.PeerCertificates, o.Roots, time.Now())))
		if len(certState.PeerCertificates) > 0 {
			leaf = certState.PeerCertificates[0]
		}
	} else if certs := parseServed(der); len(certs) > 0 {
		// Only a raw probe completed (a server that accepts nothing but pure
		// ML-KEM, or holds only an ML-DSA certificate): its chain is what
		// TLS-CERT-CHAIN and --score rate, so the other certificate checks
		// read it too.
		rep.Add(certInfoCerts(certs))
		rep.Add(chainP256Anchor(certs, trustAnchor(certs, o.Roots, time.Now())))
		leaf = certs[0]
	}
	rep.TLS = tlsFacts(certState, leaf)
	for _, res := range chainResults(chain) {
		rep.Add(res)
	}
	if r.certRequested() {
		rep.Note("the server asked for a client certificate (mutual TLS) and pqprobe presents none: TLS 1.3 key-exchange results stand, " +
			"because the server's Finished is verified before it checks the client, but a TLS 1.2 handshake the server aborts may have failed " +
			"for the missing certificate rather than for its key exchange")
	}
	switch {
	case o.Require == RequireCNSA2:
		rep.Add(r.cnsa2Require(tls13Seen, tls12Only, chain))
	case o.Require != "":
		rep.Add(requireResult(o.Require, mode))
	}
	if o.Score {
		if f, ok := scoreFacts(r, neg, ctrl, t12, pqGroup, tls13Seen, chain); ok {
			rep.Score = score.Compute(f)
		} else {
			rep.Note("score not computed: no TLS handshake completed")
		}
	}

	rep.Posture, rep.Mode, rep.Fallback = posture, mode, fallback
	rep.Auth = tlsAuth(chain, rep.Find("TLS-MLDSA"))
	rep.SetEvidence(check.EvidenceHandshake)
}
