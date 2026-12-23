package rawtls

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/admiralhr99/pqprobe/internal/neterr"
)

// Alert is a TLS alert received from the server.
type Alert struct {
	Level, Desc byte
	Encrypted   bool
}

func (a *Alert) String() string { return fmt.Sprintf("%s(%d)", AlertName(a.Desc), a.Desc) }

// Refuses reports whether the alert means "nothing you offered is acceptable":
// handshake_failure, illegal_parameter or insufficient_security.
func (a *Alert) Refuses() bool { return a.Desc == 40 || a.Desc == 47 || a.Desc == 71 }

// Outcome is everything learned from one handshake attempt.
type Outcome struct {
	CHBytes   int    // size of the first ClientHello message
	HRR       bool   // the server answered with a HelloRetryRequest
	HRRGroup  uint16 // group the HelloRetryRequest asked for
	HRRCookie bool

	Version  uint16 // 0x0304 for TLS 1.3, otherwise the ServerHello legacy version
	Suite    uint16
	Group    uint16 // group the server selected
	ShareLen int    // length of the server's key_exchange field
	ShareErr string // set when the server key_exchange could not be processed

	// KeyExchangeOK is true when the server Finished verified: both sides
	// derived the same secret from the key exchange.
	KeyExchangeOK bool
	FinishedErr   string

	SigScheme uint16 // CertificateVerify signature scheme
	// SigCheck says whether the CertificateVerify signature verified with the
	// leaf's key (one of the SigCheck* values; empty when there was none),
	// and SigCheckErr why not.
	SigCheck            string
	SigCheckErr         string
	Chain               [][]byte
	CertCompression     uint16 // RFC 8879 algorithm if server sent CompressedCertificate
	ALPN                string
	ServerGroups        []uint16 // supported_groups the server listed in EncryptedExtensions
	ClientCertRequested bool

	Alert     *Alert
	Violation string // the server broke the protocol
	Note      string // a limit of this client, not a server fault
	RTT       time.Duration
}

// TLS13 reports whether the server answered as a TLS 1.3 server.
func (o *Outcome) TLS13() bool { return o.Version == versionTLS13 }

// Answered reports whether the server replied with anything TLS-shaped.
func (o *Outcome) Answered() bool {
	return o.Version != 0 || o.HRR || o.Alert != nil || o.Violation != ""
}

// Options controls how far Handshake goes.
type Options struct {
	// VerifyFinished continues past the ServerHello, decrypts the server flight
	// and verifies its Finished message.
	VerifyFinished bool
	// FollowHRR answers a HelloRetryRequest with a second ClientHello.
	FollowHRR bool
}

var errAlertReceived = errors.New("alert received")

// Handshake runs one client handshake over conn. The caller owns dialing, the
// deadline and closing conn. A non-nil error is a transport or framing failure
// (timeout, reset, EOF, not TLS); alerts and protocol deviations by the server
// are reported in the Outcome, which is never nil and holds whatever was
// learned before an error.
func Handshake(conn net.Conn, h Hello, o Options) (*Outcome, error) {
	out := &Outcome{}
	err := handshake(conn, h, o, out)
	var v violation
	switch {
	case err == nil:
	case errors.Is(err, errAlertReceived):
		err = nil
	case errors.As(err, &v):
		out.Violation = string(v)
		err = nil
	}
	return out, err
}

type session struct {
	br  *bufio.Reader
	rd  *recCipher
	buf []byte
	out *Outcome
}

const maxHandshakeMsg = 1 << 18

// next returns the next complete handshake message (with its 4-byte header),
// reading records as needed. Alerts end the read with errAlertReceived.
func (s *session) next() (byte, []byte, error) {
	for {
		if len(s.buf) >= 4 {
			n := int(s.buf[1])<<16 | int(s.buf[2])<<8 | int(s.buf[3])
			if n > maxHandshakeMsg {
				return 0, nil, violation("handshake message length is implausible")
			}
			if len(s.buf) >= 4+n {
				raw := append([]byte(nil), s.buf[:4+n]...)
				s.buf = s.buf[4+n:]
				return raw[0], raw, nil
			}
		}
		typ, hdr, body, err := readRecord(s.br)
		if err != nil {
			return 0, nil, err
		}
		switch typ {
		case recCCS:
			continue
		case recAlert:
			a, err := parseAlert(body)
			if err != nil {
				return 0, nil, violation(err.Error())
			}
			s.out.Alert = a
			return 0, nil, errAlertReceived
		case recHandshake:
			if s.rd != nil {
				return 0, nil, violation("plaintext handshake record after the server switched to encrypted records")
			}
			s.buf = append(s.buf, body...)
		case recAppData:
			if s.rd == nil {
				return 0, nil, violation("encrypted record before the key exchange completed")
			}
			pt, err := s.rd.open(hdr, body)
			if err != nil {
				return 0, nil, violation("a server handshake record did not decrypt: the key exchange produced different secrets")
			}
			i := len(pt) - 1
			for i >= 0 && pt[i] == 0 {
				i--
			}
			if i < 0 {
				return 0, nil, violation("encrypted record without content type")
			}
			switch pt[i] {
			case recHandshake:
				s.buf = append(s.buf, pt[:i]...)
			case recAlert:
				a, err := parseAlert(pt[:i])
				if err != nil {
					return 0, nil, violation(err.Error())
				}
				a.Encrypted = true
				s.out.Alert = a
				return 0, nil, errAlertReceived
			default:
				return 0, nil, violation(fmt.Sprintf("content type %d inside the encrypted handshake", pt[i]))
			}
		default:
			return 0, nil, violation(fmt.Sprintf("unexpected record type %d during the handshake", typ))
		}
	}
}

func handshake(conn net.Conn, h Hello, o Options, out *Outcome) error {
	h.withDefaults()
	shares := make([]*keyShare, 0, len(h.Shares))
	for _, g := range h.Shares {
		ks, err := newKeyShare(g)
		if err != nil {
			return err
		}
		if h.InvalidEncapsulationKey {
			ks = invalidEK(ks)
		}
		shares = append(shares, ks)
	}
	var random [32]byte
	sid := make([]byte, 32)
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	if _, err := rand.Read(sid); err != nil {
		return err
	}
	ch := buildClientHello(&h, random, sid, shares, nil)
	out.CHBytes = len(ch)
	start := time.Now()
	if err := writeClientHello(conn, 0x0301, ch, h.MaxRecordBytes); err != nil {
		return err
	}
	s := &session{br: bufio.NewReader(conn), out: out}

	typ, shRaw, err := s.next()
	if err != nil {
		return err
	}
	out.RTT = time.Since(start)
	if typ != hsServerHello {
		return violation(fmt.Sprintf("first handshake message is type %d, not ServerHello", typ))
	}
	sh, err := parseServerHello(shRaw[4:])
	if err != nil {
		return violation(err.Error())
	}
	if !sh.isHRR && sh.selVersion != versionTLS13 {
		out.Version, out.Suite = sh.version, sh.suite
		return nil
	}
	if sh.selVersion != versionTLS13 {
		return violation("HelloRetryRequest without supported_versions TLS 1.3")
	}

	var tr []byte
	if sh.isHRR {
		out.Version, out.Suite = versionTLS13, sh.suite
		out.HRR, out.HRRGroup, out.HRRCookie = true, sh.group, len(sh.cookie) > 0
		if !o.FollowHRR {
			return nil
		}
		sp, ok := suiteFor(sh.suite)
		switch {
		case !ok:
			return violation("HelloRetryRequest selected a cipher suite that was not offered")
		case !slices.Contains(h.Groups, sh.group):
			return violation("HelloRetryRequest selected a group that is not in supported_groups")
		case slices.Contains(h.Shares, sh.group):
			return violation("HelloRetryRequest asked for a group a key share was already sent for")
		}
		ks2, kerr := newKeyShare(sh.group)
		if kerr != nil {
			out.Note = "cannot follow the HelloRetryRequest: " + kerr.Error()
			return nil
		}
		h2 := h
		h2.Shares = []uint16{sh.group}
		ch2 := buildClientHello(&h2, random, sid, []*keyShare{ks2}, sh.cookie)
		tr = append(tr, hsMessageHash, 0, 0, byte(sp.hash().Size()))
		tr = append(tr, hashOf(sp.hash, ch)...)
		tr = append(tr, shRaw...)
		tr = append(tr, ch2...)
		if werr := writeClientHello(conn, 0x0303, ch2, h.MaxRecordBytes); werr != nil {
			return werr
		}
		shares = []*keyShare{ks2}
		hrrSuite := sh.suite
		typ, shRaw, err = s.next()
		if err != nil {
			return err
		}
		if typ != hsServerHello {
			return violation(fmt.Sprintf("handshake message type %d after the second ClientHello, not ServerHello", typ))
		}
		sh, err = parseServerHello(shRaw[4:])
		if err != nil {
			return violation(err.Error())
		}
		switch {
		case sh.isHRR:
			return violation("a second HelloRetryRequest")
		case sh.selVersion != versionTLS13:
			return violation("ServerHello after HelloRetryRequest is not TLS 1.3")
		case sh.suite != hrrSuite:
			return violation("ServerHello changed the cipher suite chosen in the HelloRetryRequest")
		}
	} else {
		tr = append(tr, ch...)
	}
	tr = append(tr, shRaw...)

	out.Version, out.Suite, out.Group = versionTLS13, sh.suite, sh.group
	sp, ok := suiteFor(sh.suite)
	if !ok {
		return violation(fmt.Sprintf("server selected cipher suite 0x%04x, which was not offered or cannot be decrypted here", sh.suite))
	}
	var ks *keyShare
	for _, k := range shares {
		if k.group == sh.group {
			ks = k
		}
	}
	if ks == nil || !sh.hasShare {
		return violation(fmt.Sprintf("server selected group %s without a client key share for it", GroupName(sh.group)))
	}
	out.ShareLen = len(sh.share)
	if ks.probeOnly {
		// No secret exists for this share, so the exchange cannot be completed or
		// verified. The ServerHello is what the probe was built to read: the group
		// the server picked and whether its share has the size the group defines.
		if want := LookupGroup(sh.group).ServerShare; len(sh.share) != want {
			out.ShareErr = fmt.Sprintf("server key_exchange is %d bytes, want %d", len(sh.share), want)
		}
		return nil
	}
	secret, err := ks.derive(sh.share)
	if err != nil {
		out.ShareErr = err.Error()
		return nil
	}
	if !o.VerifyFinished {
		return nil
	}
	return verifyFlight(conn, s, sp, secret, tr, out)
}

// verifyFlight decrypts the server flight and checks its Finished message. On
// success it completes the handshake politely (client Finished, close_notify)
// so the server does not log a failed connection.
func verifyFlight(conn net.Conn, s *session, sp suiteParams, secret, tr []byte, out *Outcome) error {
	k := handshakeKeys(sp, secret, tr)
	rd, err := newRecCipher(sp, k.sHS)
	if err != nil {
		return err
	}
	s.rd = rd
	for first := true; ; first = false {
		typ, raw, err := s.next()
		if err != nil {
			return err
		}
		body := raw[4:]
		if first && typ != hsEncryptedExtensions {
			return violation(fmt.Sprintf("server flight starts with handshake type %d, not EncryptedExtensions", typ))
		}
		switch typ {
		case hsEncryptedExtensions:
			if err := parseEncryptedExtensions(body, out); err != nil {
				return violation(err.Error())
			}
		case hsCertificateRequest:
			out.ClientCertRequested = true
		case hsCertificate:
			chain, err := parseCertificate(body)
			if err != nil {
				return violation(err.Error())
			}
			out.Chain = chain
		case hsCompressedCert:
			alg, chain, err := parseCompressedCertificate(body)
			if err != nil {
				return violation(err.Error())
			}
			out.CertCompression = alg
			if len(chain) > 0 {
				out.Chain = chain
			}
		case hsCertificateVerify:
			cv := &reader{b: body}
			out.SigScheme = cv.u16()
			sig := cv.vec16()
			if cv.bad {
				return violation("malformed CertificateVerify")
			}
			var leaf []byte
			if len(out.Chain) > 0 {
				leaf = out.Chain[0]
			}
			out.SigCheck, out.SigCheckErr = checkCertVerify(leaf, out.SigScheme, sig, sp.hash, tr)
			if leaf == nil && out.CertCompression != 0 {
				out.SigCheckErr = "the certificate was sent " + CertCompName(out.CertCompression) +
					"-compressed (RFC 8879) and pqprobe inflates only zlib, so the chain is unknown"
			}
		case hsFinished:
			if !hmac.Equal(k.finishedMAC(k.sHS, tr), body) {
				out.FinishedErr = "server Finished did not verify: the server derived a different secret"
				return nil
			}
			out.KeyExchangeOK = true
			tr = append(tr, raw...)
			if !out.ClientCertRequested {
				finishClient(conn, k, tr)
			}
			return nil
		default:
			return violation(fmt.Sprintf("unexpected handshake message type %d in the server flight", typ))
		}
		tr = append(tr, raw...)
	}
}

// writeClientHello writes ch as one TLS handshake record, or across multiple
// records of at most maxRec bytes each when maxRec > 0 (RFC 8446 §5.1).
func writeClientHello(conn net.Conn, ver uint16, ch []byte, maxRec int) error {
	if maxRec <= 0 || len(ch) <= maxRec {
		_, err := conn.Write(tlsRecord(recHandshake, ver, ch))
		return err
	}
	for off := 0; off < len(ch); off += maxRec {
		end := off + maxRec
		if end > len(ch) {
			end = len(ch)
		}
		if _, err := conn.Write(tlsRecord(recHandshake, ver, ch[off:end])); err != nil {
			return err
		}
	}
	return nil
}

// finishClient sends the client Finished and a close_notify, best effort.
func finishClient(conn net.Conn, k *keys, tr []byte) {
	wc, err := newRecCipher(k.sp, k.cHS)
	if err != nil {
		return
	}
	verify := k.finishedMAC(k.cHS, tr)
	msg := append([]byte{hsFinished, 0, 0, byte(len(verify))}, verify...)
	if _, err := conn.Write(wc.seal(append(msg, recHandshake))); err != nil {
		return
	}
	ac, err := newRecCipher(k.sp, k.clientAppSecret(tr))
	if err != nil {
		return
	}
	_, _ = conn.Write(ac.seal([]byte{1, 0, recAlert}))
}

// ErrKind classifies a transport error.
type ErrKind int

// Error kinds.
const (
	KindOther ErrKind = iota
	KindTimeout
	KindReset
	KindClosed
	KindNotTLS
	KindRefused
)

func (k ErrKind) String() string {
	switch k {
	case KindTimeout:
		return "timeout"
	case KindReset:
		return "connection reset"
	case KindClosed:
		return "closed without a TLS reply"
	case KindNotTLS:
		return "not TLS"
	case KindRefused:
		return "connection refused"
	}
	return "error"
}

// Classify sorts a Handshake or ProbeVersion error into a kind.
func Classify(err error) ErrKind {
	var ne net.Error
	switch {
	case err == nil:
		return KindOther
	case errors.Is(err, ErrNotTLS):
		return KindNotTLS
	case errors.Is(err, ErrClosed):
		return KindClosed
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return KindTimeout
	case neterr.IsReset(err):
		return KindReset
	case neterr.IsRefused(err):
		return KindRefused
	}
	return KindOther
}
