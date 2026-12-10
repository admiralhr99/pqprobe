package sshprobe

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/neterr"
)

// Outcome says how one confirming key exchange ended.
type Outcome string

const (
	// OutcomeVerified: the reply was well formed and the host-key signature over
	// the exchange hash verified. The hash covers the shared secret, so the
	// server derived the same secret pqprobe did.
	OutcomeVerified Outcome = "verified"
	// OutcomeReply: a well-formed reply whose host key or signature type pqprobe
	// does not verify, so the shared secret is not confirmed.
	OutcomeReply Outcome = "reply"
	// OutcomeBadSignature: a well-formed reply whose signature did not verify.
	OutcomeBadSignature Outcome = "bad-signature"
	// OutcomeMalformed: the reply broke the message layout of the method.
	OutcomeMalformed Outcome = "malformed"
	// OutcomeRefused: the server ended the exchange after the client init.
	OutcomeRefused Outcome = "refused"
	// OutcomeError: no verdict (connect, banner, KEXINIT or timeout trouble).
	OutcomeError Outcome = "error"
)

// exchange is the record of one confirming key exchange.
type exchange struct {
	method   string
	outcome  Outcome
	hostKey  hostKeyInfo
	keyBlob  []byte // the host key blob the server sent
	replyLen int
	detail   string
	raw      string // server- or error-supplied text, already cleaned
	explicit bool   // the refusal was a message (DISCONNECT, UNIMPLEMENTED), not just a closed connection
	retry    bool   // the failure was a passing network fault
}

// answered reports whether the server returned a well-formed signed reply,
// i.e. it does not refuse pqprobe as a client.
func (e *exchange) answered() bool { return e.outcome == OutcomeVerified || e.outcome == OutcomeReply }

func (e *exchange) errored(stage string, err error) *exchange {
	e.outcome, e.detail, e.raw, e.retry = OutcomeError, stage, cleanText(err.Error()), transient(err)
	return e
}

// runExchange runs one confirming exchange with the Options.Retries policy. A
// refusal that is only a closed connection is repeated once before it stands,
// so a reset on a flaky path is not read as the server's refusal.
func runExchange(ctx context.Context, o Options, m kexMethod, force []string) *exchange {
	repeated := false
	for attempt := 0; ; attempt++ {
		ex := oneExchange(ctx, o, m, force)
		again := false
		switch ex.outcome {
		case OutcomeError:
			again = ex.retry && attempt < o.Retries
		case OutcomeRefused:
			if !ex.explicit && !repeated {
				repeated, again = true, true
			}
		}
		if !again || ctx.Err() != nil || !pause(ctx, backoff(attempt)) {
			return ex
		}
	}
}

// oneExchange opens a connection, reads the server's KEXINIT, answers with a
// KEXINIT that offers only method and the host-key algorithms pqprobe can
// verify, sends the client init and reads the reply. force overrides the
// host-key algorithms offered (tests). The connection is dropped before
// NEWKEYS; nothing is authenticated.
func oneExchange(ctx context.Context, o Options, m kexMethod, force []string) *exchange {
	ex := &exchange{method: m.name}
	s, err := openSession(ctx, o)
	if err != nil {
		return ex.errored("connecting", err)
	}
	defer s.close()
	if err := s.sendBanner(); err != nil {
		return ex.errored("sending the banner", err)
	}
	is, ki, err := s.readKexInit()
	if err != nil {
		return ex.errored("reading the server's KEXINIT", err)
	}
	offer, _ := offerHostKeyAlgs(ki.HostKeys)
	if o.KnownHosts != nil {
		offer = preferKnown(offer, o.KnownHosts.keyTypes(knownHostNames(o.Host, o.Port, o.IP)))
	}
	if force != nil {
		offer = force
	}
	// The encryption, MAC and compression lists are the server's own, so the
	// negotiation cannot fail on them; only the method under test is offered.
	ic, err := marshalKexInit(&KexInit{Kex: []string{m.name}, HostKeys: offer,
		EncC2S: ki.EncC2S, EncS2C: ki.EncS2C, MacC2S: ki.MacC2S, MacS2C: ki.MacS2C,
		CompC2S: ki.CompC2S, CompS2C: ki.CompS2C})
	if err != nil {
		return ex.errored("building the KEXINIT", err)
	}
	kc, err := newKexClient(m)
	if err != nil {
		return ex.errored("generating the ephemeral keys", err)
	}
	if err := writePacket(s.conn, ic); err != nil {
		return ex.errored("sending the KEXINIT", err)
	}
	if err := writePacket(s.conn, append([]byte{msgKexClientInit}, appendString(nil, kc.init)...)); err != nil {
		return ex.errored("sending the key exchange init", err)
	}
	return readReply(s, kc, ic, is, ex)
}

// readReply reads packets until the key exchange reply, a disconnect, or
// something that cannot be a reply.
func readReply(s *session, kc *kexClient, ic, is []byte, ex *exchange) *exchange {
	for i := 0; i < 8; i++ {
		p, err := readPacket(s.r)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || neterr.IsReset(err) {
				ex.outcome = OutcomeRefused
				ex.detail = "the server closed the connection after the key exchange init"
				ex.raw = cleanText(err.Error())
				return ex
			}
			return ex.errored("waiting for the server's reply", err)
		}
		if len(p) == 0 {
			continue
		}
		switch p[0] {
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			code, desc := parseDisconnect(p)
			ex.outcome, ex.explicit = OutcomeRefused, true
			ex.detail = fmt.Sprintf("the server sent SSH_MSG_DISCONNECT (reason %d)", code)
			ex.raw = desc
			return ex
		case msgUnimplemented:
			ex.outcome, ex.explicit = OutcomeRefused, true
			ex.detail = "the server answered SSH_MSG_UNIMPLEMENTED to the key exchange init"
			return ex
		case msgKexServerReply:
			return kc.finish(s.banner, ic, is, p, ex)
		default:
			ex.outcome = OutcomeMalformed
			ex.detail = fmt.Sprintf("message type %d arrived where the key exchange reply belongs", p[0])
			return ex
		}
	}
	ex.outcome, ex.detail = OutcomeMalformed, "no key exchange reply within eight messages"
	return ex
}

// parseDisconnect reads SSH_MSG_DISCONNECT: reason code, description, language.
func parseDisconnect(p []byte) (uint32, string) {
	w := wire{b: p[1:]}
	code := w.uint32()
	desc := w.string()
	if w.err != nil {
		return code, ""
	}
	return code, cleanText(string(desc))
}

// finish checks the server's reply: the layout, the shared secret derived from
// it, and the host-key signature over the exchange hash.
func (c *kexClient) finish(vs string, ic, is, payload []byte, ex *exchange) *exchange {
	w := wire{b: payload[1:]}
	ks, sreply, sig := w.string(), w.string(), w.string()
	if !w.done() {
		ex.outcome = OutcomeMalformed
		ex.detail = "the reply is not three length-prefixed strings (host key, server value, signature)"
		return ex
	}
	ex.replyLen = len(sreply)
	k, err := c.secret(sreply)
	if err != nil {
		ex.outcome = OutcomeMalformed
		ex.detail = fmt.Sprintf("the %d-byte server value is not valid for %s", len(sreply), c.m.name)
		ex.raw = cleanText(err.Error())
		return ex
	}
	h := exchangeHash(c.m, clientBanner, vs, ic, is, ks, c.init, sreply, k)
	info, res, err := verifyHostSignature(ks, sig, h)
	ex.hostKey, ex.keyBlob = info, append([]byte(nil), ks...)
	switch res {
	case sigVerified:
		ex.outcome = OutcomeVerified
	case sigUnsupported:
		ex.outcome = OutcomeReply
		ex.detail = fmt.Sprintf("host key %s with signature %s is not one pqprobe verifies", info.Type, info.Alg)
	default:
		ex.outcome = OutcomeBadSignature
		if err != nil {
			ex.raw = cleanText(err.Error())
		}
	}
	return ex
}

// confirm runs a confirming exchange for every ML-KEM hybrid the server
// advertises and adds one SSH-KEX-CONFIRMED result per advertised PQ method.
// A refusal counts against the server only when another exchange with the
// same server completed on its own connection (a PQ method that answered, or
// a classical control exchange); otherwise pqprobe cannot tell the server's
// refusal of the method from the server's refusal of pqprobe.
func confirm(ctx context.Context, o Options, rep *check.Report, ki *KexInit) {
	type run struct {
		name string
		ex   *exchange // nil: advertised but not runnable
	}
	var runs []run
	seen := map[string]bool{}
	for _, k := range ki.Kex {
		if seen[k] || isPseudoKex(k) || !IsPQKex(k) {
			continue
		}
		seen[k] = true
		if same, ok := kexAliases[k]; ok && seenIn(ki.Kex, same) {
			continue // the same method under its other name runs instead
		}
		if m, ok := hybridByName(k); ok {
			runs = append(runs, run{k, runExchange(ctx, o, m, nil)})
		} else {
			runs = append(runs, run{k, nil})
		}
	}

	control, refused := "", false
	var verified *exchange // the first exchange whose host-key signature verified
	for _, r := range runs {
		if r.ex == nil {
			continue
		}
		if r.ex.answered() && control == "" {
			control = r.name
		}
		if r.ex.outcome == OutcomeVerified && verified == nil {
			verified = r.ex
		}
		if r.ex.outcome == OutcomeRefused {
			refused = true
		}
	}
	if refused && control == "" {
		for _, cm := range controlMethods {
			if !seenIn(ki.Kex, cm.name) {
				continue
			}
			if c := runExchange(ctx, o, cm, nil); c.answered() {
				control = cm.name
				if c.outcome == OutcomeVerified && verified == nil {
					verified = c
				}
			}
			break
		}
	}
	defer func() {
		defer func() { markObservedHostKey(rep, verified) }()
		if o.KnownHosts == nil {
			return
		}
		// Only a verified signature proves the server holds the key it sent,
		// so only such a key is compared with known_hosts. A server with no
		// ML-KEM hybrid pqprobe can run (sntrup761 only, or classical only)
		// gets one classical exchange for the key.
		if verified == nil {
			for _, cm := range controlMethods {
				if !seenIn(ki.Kex, cm.name) {
					continue
				}
				if c := runExchange(ctx, o, cm, nil); c.outcome == OutcomeVerified {
					verified = c
				}
				break
			}
		}
		if verified != nil {
			rep.Add(knownHostsResult(o.KnownHosts, knownHostNames(o.Host, o.Port, o.IP),
				verified.hostKey.Type, verified.keyBlob, check.EvidenceHandshake))
		}
	}()

	allRefused, anyRunnable, anyUnrunnable := true, false, false
	for _, r := range runs {
		if r.ex == nil {
			anyUnrunnable = true
			rep.Add(unrunnableResult(r.name))
			continue
		}
		anyRunnable = true
		res := confirmResult(r.ex, control)
		for alias, same := range kexAliases {
			if same == r.name && seenIn(ki.Kex, alias) {
				res.Detail += "; the server also lists it as " + alias + ", the same method under its earlier name, which was not run again"
			}
		}
		rep.Add(res)
		if r.ex.outcome != OutcomeRefused || control == "" {
			allRefused = false
		}
	}
	if anyRunnable && allRefused && !anyUnrunnable {
		rep.Posture = check.PostureClassical
		rep.Mode = check.ModeClassicalOnly
		rep.Note("every PQ hybrid the server advertises was refused when pqprobe offered it alone, while " + control +
			" completed: from this vantage point the server serves classical key exchange only")
	}
}

// kexAliases maps a method name to the name the same method has elsewhere.
// OpenSSH 9.9 and later advertise sntrup761x25519-sha512 next to its
// pre-standard @openssh.com name; one exchange answers for both.
var kexAliases = map[string]string{
	"sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
}

func seenIn(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

func unrunnableResult(name string) check.Result {
	name = cleanText(name)
	return check.Result{ID: "SSH-KEX-CONFIRMED", Subject: name, Title: "Hybrid KEX " + name + ": confirmed by an exchange",
		Status: check.Info, Evidence: check.EvidenceAdvertised,
		Detail: "advertised only: pqprobe has no implementation of this method to run"}
}

func kexSpecRef(method string) string {
	if len(method) >= 9 && method[:9] == "sntrup761" {
		return "RFC 9941"
	}
	if len(method) >= 5 && method[:5] == "mlkem" {
		return "RFC 10042"
	}
	return "the SSH key-exchange specification"
}

// ConfirmedSigPrefix starts an SSH-KEX-CONFIRMED detail when the server's
// host-key signature over the exchange hash verified. The CBOM writer reads it.
const ConfirmedSigPrefix = "exchange completed: the "

// confirmResult turns one exchange into a result. control names the exchange
// that completed with the same server, or is empty.
func confirmResult(ex *exchange, control string) check.Result {
	r := check.Result{ID: "SSH-KEX-CONFIRMED", Subject: ex.method,
		Title: "Hybrid KEX " + ex.method + ": confirmed by an exchange", Raw: ex.raw}
	spec := kexSpecRef(ex.method)
	switch ex.outcome {
	case OutcomeVerified:
		r.Status, r.Evidence = check.Pass, check.EvidenceHandshake
		r.Detail = fmt.Sprintf(ConfirmedSigPrefix+"%s signature over the exchange hash verified (%d-byte server value)", ex.hostKey.Alg, ex.replyLen)
	case OutcomeReply:
		r.Status, r.Evidence = check.Pass, check.EvidenceKeyShare
		r.Detail = fmt.Sprintf("the server answered with a well-formed %d-byte value, but %s, so the shared secret is not confirmed", ex.replyLen, ex.detail)
	case OutcomeBadSignature:
		r.Status, r.Evidence = check.Warn, check.EvidenceKeyShare
		r.Detail = fmt.Sprintf("the server answered (%d-byte value) but its %s signature did not verify against the exchange hash pqprobe computed: "+
			"either the server's exchange differs from %s or pqprobe's does", ex.replyLen, ex.hostKey.Alg, spec)
		r.Fix = "Cross-check with a real client: ssh -vv -o KexAlgorithms=" + ex.method + " <host>"
	case OutcomeMalformed:
		r.Status = check.Warn
		r.Detail = "the server's reply breaks the layout " + spec + " defines: " + ex.detail
		r.Fix = "Cross-check with a real client: ssh -vv -o KexAlgorithms=" + ex.method + " <host>"
	case OutcomeRefused:
		if control != "" {
			r.Status, r.Evidence = check.Fail, check.EvidenceComparison
			r.Detail = ex.detail + "; " + control + " completed on a separate connection, so the refusal is specific to this method"
			r.Fix = "Check the sshd log (LogLevel DEBUG) and any Match block that sets KexAlgorithms for this source address."
		} else {
			r.Status = check.Unknown
			r.Detail = ex.detail + "; no other exchange with this server completed, so a refusal of this method cannot be told from a refusal of pqprobe"
		}
	default:
		r.Status = check.Unknown
		r.Detail = "no verdict: " + ex.detail
	}
	return r
}
