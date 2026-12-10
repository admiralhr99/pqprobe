// Package starttls upgrades a plaintext connection to TLS the way mail, FTP,
// PostgreSQL and RDP clients do, so the TLS probes can run on those ports.
//
// The dialogue stops where the next bytes on the wire are a TLS ClientHello: the
// greeting is read, the server's capabilities are checked, the upgrade command
// is sent and its positive reply is read. Nothing is authenticated, and no mail,
// file or query is touched.
//
// STARTTLS is opportunistic by design: a network attacker who strips the
// capability or the reply leaves both ends in plaintext. A post-quantum key
// exchange only helps when the client refuses to continue without TLS (MTA-STS
// or DANE for SMTP, ssl_mode=require for PostgreSQL, and so on).
package starttls

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// Protocol names an application protocol with an in-band upgrade to TLS.
type Protocol string

// Supported protocols.
const (
	SMTP     Protocol = "smtp"     // RFC 3207, EHLO then STARTTLS
	IMAP     Protocol = "imap"     // RFC 2595 and RFC 9051, CAPABILITY then STARTTLS
	POP3     Protocol = "pop3"     // RFC 2595, CAPA then STLS
	FTP      Protocol = "ftp"      // RFC 4217, AUTH TLS
	Postgres Protocol = "postgres" // the SSLRequest message of the frontend/backend protocol
	RDP      Protocol = "rdp"      // MS-RDPBCGR, X.224 Connection Request/Confirm
)

// Protocols lists the supported protocols.
func Protocols() []Protocol { return []Protocol{SMTP, IMAP, POP3, FTP, Postgres, RDP} }

func names() string {
	var s []string
	for _, p := range Protocols() {
		s = append(s, string(p))
	}
	return strings.Join(s, ", ")
}

// Parse validates a protocol name, ignoring case; "postgresql" means Postgres.
func Parse(s string) (Protocol, error) {
	name := strings.ToLower(strings.TrimSpace(s))
	if name == "postgresql" {
		name = string(Postgres)
	}
	for _, p := range Protocols() {
		if string(p) == name {
			return p, nil
		}
	}
	return "", fmt.Errorf("unknown STARTTLS protocol %q (use one of: %s)", safetext.Clean(s, 40), names())
}

// DefaultPort is the port the protocol listens on when TLS is negotiated in-band.
// The implicit-TLS ports (465, 993, 995, 990) are not STARTTLS ports.
func (p Protocol) DefaultPort() int {
	switch p {
	case SMTP:
		return 25
	case IMAP:
		return 143
	case POP3:
		return 110
	case FTP:
		return 21
	case Postgres:
		return 5432
	case RDP:
		return 3389
	}
	return 0
}

// ForPort returns the protocol that conventionally listens on port with an
// in-band upgrade: 25 and 587 SMTP, 143 IMAP, 110 POP3, 21 FTP, 5432 PostgreSQL,
// 3389 RDP.
func ForPort(port int) (Protocol, bool) {
	switch port {
	case 25, 587:
		return SMTP, true
	case 143:
		return IMAP, true
	case 110:
		return POP3, true
	case 21:
		return FTP, true
	case 5432:
		return Postgres, true
	case 3389:
		return RDP, true
	}
	return "", false
}

// ErrNotOffered is matched by errors.Is when the server's own reply shows that
// it will not upgrade the connection: on this port it speaks plaintext only.
// Anything else that goes wrong (a refusal for a temporary reason, a timeout, a
// reset, a malformed reply) leaves the question open and is not ErrNotOffered.
var ErrNotOffered = errors.New("STARTTLS is not offered")

// Error is a failed upgrade. Unwrap gives the network error, a context error or
// ErrNotOffered. Server text in Msg has been cleaned of control characters.
//
// Every failure before the TLS handshake can start, failing to connect included,
// is an *Error. A caller can therefore tell a connection that came back from the
// upgrade from one that never did: any other error came from the TLS layer.
type Error struct {
	Proto Protocol
	Msg   string
	Err   error
}

func (e *Error) Error() string {
	s := "starttls " + string(e.Proto) + ": " + e.Msg
	if e.Err != nil && !errors.Is(e.Err, ErrNotOffered) {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

func notOffered(p Protocol, format string, a ...any) error {
	return &Error{Proto: p, Msg: fmt.Sprintf(format, a...), Err: ErrNotOffered}
}

func fail(p Protocol, format string, a ...any) error {
	return &Error{Proto: p, Msg: fmt.Sprintf(format, a...)}
}

// quote renders server text for an error message: cleaned, capped and quoted.
func quote(s string) string { return strconv.Quote(safetext.Clean(s, 120)) }

// DefaultHelo is the name sent in the SMTP EHLO command. The .invalid top-level
// domain is reserved (RFC 2606), so it cannot be mistaken for a real host.
const DefaultHelo = "pqprobe.invalid"

// ValidHelo reports whether s can be sent as the EHLO argument: printable ASCII
// without spaces, so it cannot inject a second command.
func ValidHelo(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// Limits on what a server may send during the dialogue.
const (
	maxLine       = 4096     // bytes in one reply line
	maxReplyLines = 64       // lines in one reply
	maxReplyBytes = 64 << 10 // bytes in all replies together
	// maxUpgradeTime bounds the dialogue when the context has no deadline.
	maxUpgradeTime = 30 * time.Second
)

// Dialer connects through Base and then runs the upgrade dialogue, so the
// connection it returns is ready for a TLS ClientHello.
type Dialer struct {
	Base  dial.ContextDialer
	Proto Protocol
	Helo  string // SMTP EHLO name; DefaultHelo when empty
}

// DialContext implements dial.ContextDialer.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	helo := d.Helo
	if helo == "" {
		helo = DefaultHelo
	}
	if d.Proto == SMTP && !ValidHelo(helo) {
		return nil, fail(d.Proto, "invalid EHLO name %s", quote(helo))
	}
	conn, err := d.Base.DialContext(ctx, network, addr)
	if err != nil {
		return nil, &Error{Proto: d.Proto, Msg: "connecting", Err: err}
	}
	if err := Upgrade(ctx, conn, d.Proto, helo); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Upgrade runs the dialogue on an open connection. The context's deadline bounds
// every read and write, and cancelling it closes the connection. On success the
// connection deadline is cleared and the next bytes belong to the TLS handshake.
func Upgrade(ctx context.Context, conn net.Conn, p Protocol, helo string) error {
	run, ok := upgraders[p]
	if !ok {
		return fail(p, "unsupported protocol")
	}
	if helo == "" {
		helo = DefaultHelo
	}
	deadline, has := ctx.Deadline()
	if !has {
		deadline = time.Now().Add(maxUpgradeTime)
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err := run(&peer{p: p, c: conn, br: bufio.NewReaderSize(conn, maxLine)}, helo)
	if !stop() {
		// The context ended while the dialogue ran and the connection was
		// closed under it: its error is the useful one.
		return &Error{Proto: p, Msg: "interrupted", Err: ctx.Err()}
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

var upgraders = map[Protocol]func(*peer, string) error{
	SMTP:     smtpUpgrade,
	IMAP:     imapUpgrade,
	POP3:     pop3Upgrade,
	FTP:      ftpUpgrade,
	Postgres: pgUpgrade,
	RDP:      rdpUpgrade,
}

// peer is the connection plus a bounded line reader.
type peer struct {
	p    Protocol
	c    net.Conn
	br   *bufio.Reader
	read int
}

// line reads one line without its line ending. stage names what is being read
// and ends up in the error.
func (pr *peer) line(stage string) (string, error) {
	b, err := pr.br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", fail(pr.p, "%s: a reply line is longer than %d bytes", stage, maxLine)
		}
		if errors.Is(err, io.EOF) && len(b) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return "", &Error{Proto: pr.p, Msg: stage, Err: err}
	}
	pr.read += len(b)
	if pr.read > maxReplyBytes {
		return "", fail(pr.p, "%s: the server sent more than %d bytes", stage, maxReplyBytes)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (pr *peer) send(stage, s string) error {
	if _, err := io.WriteString(pr.c, s); err != nil {
		return &Error{Proto: pr.p, Msg: stage, Err: err}
	}
	return nil
}

// done checks that nothing followed the server's final reply. The next bytes the
// server sends answer the ClientHello, so anything already buffered was written
// into the plaintext phase by the server or by someone on the path (the
// STARTTLS command-injection class of bugs, CVE-2011-0411 and CVE-2021-23222).
func (pr *peer) done() error {
	if pr.br.Buffered() > 0 {
		return fail(pr.p, "the server sent data after its reply to the upgrade request (plaintext injection or a broken server)")
	}
	return nil
}

// reply is a numeric reply as SMTP and FTP send them.
type reply struct {
	code  int
	lines []string
}

func (r reply) text() string { return strings.Join(r.lines, " ") }

// splitCode splits "250-text" and "250 text": the code, the separator and the
// text. A line of just three digits counts as a final line.
func splitCode(l string) (code int, sep byte, text string, ok bool) {
	if len(l) < 3 {
		return 0, 0, "", false
	}
	for i := 0; i < 3; i++ {
		if l[i] < '0' || l[i] > '9' {
			return 0, 0, "", false
		}
	}
	code = int(l[0]-'0')*100 + int(l[1]-'0')*10 + int(l[2]-'0')
	if len(l) == 3 {
		return code, ' ', "", true
	}
	if l[3] != ' ' && l[3] != '-' {
		return 0, 0, "", false
	}
	return code, l[3], l[4:], true
}

// coded reads a possibly multi-line reply: the first line is "ddd-" or "ddd ",
// and the last line repeats the code followed by a space. Lines in between may
// be free text, which RFC 959 allows for FTP.
func (pr *peer) coded(stage string) (reply, error) {
	var rp reply
	for i := 0; i < maxReplyLines; i++ {
		l, err := pr.line(stage)
		if err != nil {
			return rp, err
		}
		code, sep, text, ok := splitCode(l)
		if i == 0 {
			if !ok {
				return rp, fail(pr.p, "%s: not a numeric reply: %s", stage, quote(l))
			}
			rp.code = code
		}
		if ok && code == rp.code {
			rp.lines = append(rp.lines, text)
			if sep == ' ' {
				return rp, nil
			}
			continue
		}
		rp.lines = append(rp.lines, l)
	}
	return rp, fail(pr.p, "%s: the reply is longer than %d lines", stage, maxReplyLines)
}

// hasKeyword reports whether some line starts with kw, ignoring case. Capability
// lines are a keyword followed by optional parameters.
func hasKeyword(lines []string, kw string) bool {
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], kw) {
			return true
		}
	}
	return false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func smtpUpgrade(pr *peer, helo string) error {
	if !ValidHelo(helo) {
		return fail(pr.p, "invalid EHLO name %s", quote(helo))
	}
	rp, err := pr.coded("reading the greeting")
	if err != nil {
		return err
	}
	if rp.code != 220 {
		return fail(pr.p, "the server did not greet with 220: %d %s", rp.code, quote(rp.text()))
	}
	if err := pr.send("sending EHLO", "EHLO "+helo+"\r\n"); err != nil {
		return err
	}
	if rp, err = pr.coded("reading the EHLO reply"); err != nil {
		return err
	}
	switch rp.code {
	case 250:
		if !hasKeyword(rp.lines, "STARTTLS") {
			return notOffered(pr.p, "the EHLO reply lists no STARTTLS capability: %s", quote(rp.text()))
		}
	case 500, 502, 504: // command not recognized or not implemented: no ESMTP, so no STARTTLS
		return notOffered(pr.p, "the server does not support EHLO, so it has no STARTTLS: %d %s", rp.code, quote(rp.text()))
	default:
		return fail(pr.p, "EHLO was refused: %d %s", rp.code, quote(rp.text()))
	}
	if err := pr.send("sending STARTTLS", "STARTTLS\r\n"); err != nil {
		return err
	}
	if rp, err = pr.coded("reading the STARTTLS reply"); err != nil {
		return err
	}
	if rp.code != 220 {
		return fail(pr.p, "STARTTLS was refused although it is advertised: %d %s", rp.code, quote(rp.text()))
	}
	return pr.done()
}

// imapCommand sends "tag command" and reads until the tagged completion line.
// It returns the tokens of every untagged CAPABILITY line, upper-cased.
func (pr *peer) imapCommand(tag, command, stage string) ([]string, error) {
	if err := pr.send(stage, tag+" "+command+"\r\n"); err != nil {
		return nil, err
	}
	var caps []string
	for i := 0; i < maxReplyLines; i++ {
		l, err := pr.line(stage)
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasPrefix(l, tag+" "):
			f := strings.Fields(l[len(tag)+1:])
			if len(f) > 0 && strings.EqualFold(f[0], "OK") {
				return caps, nil
			}
			return nil, fail(pr.p, "%s was refused: %s", command, quote(l))
		case hasPrefixFold(l, "* BYE"):
			return nil, fail(pr.p, "the server ended the session: %s", quote(l))
		case hasPrefixFold(l, "* CAPABILITY"):
			for _, t := range strings.Fields(l)[2:] {
				caps = append(caps, strings.ToUpper(t))
			}
		}
	}
	return nil, fail(pr.p, "%s: the reply is longer than %d lines", stage, maxReplyLines)
}

func imapUpgrade(pr *peer, _ string) error {
	l, err := pr.line("reading the greeting")
	if err != nil {
		return err
	}
	switch {
	case hasPrefixFold(l, "* OK"):
	case hasPrefixFold(l, "* PREAUTH"):
		return fail(pr.p, "the server greeted with PREAUTH: an authenticated connection cannot start TLS")
	default:
		return fail(pr.p, "not an IMAP greeting: %s", quote(l))
	}
	caps, err := pr.imapCommand("a001", "CAPABILITY", "reading the CAPABILITY reply")
	if err != nil {
		return err
	}
	has := false
	for _, c := range caps {
		if c == "STARTTLS" {
			has = true
		}
	}
	if !has {
		return notOffered(pr.p, "the CAPABILITY list has no STARTTLS: %s", quote(strings.Join(caps, " ")))
	}
	if _, err := pr.imapCommand("a002", "STARTTLS", "reading the STARTTLS reply"); err != nil {
		return err
	}
	return pr.done()
}

func pop3Upgrade(pr *peer, _ string) error {
	l, err := pr.line("reading the greeting")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(l, "+OK") {
		return fail(pr.p, "the server did not greet with +OK: %s", quote(l))
	}
	if err := pr.send("sending CAPA", "CAPA\r\n"); err != nil {
		return err
	}
	if l, err = pr.line("reading the CAPA reply"); err != nil {
		return err
	}
	viaCapa := false
	switch {
	case strings.HasPrefix(l, "+OK"):
		viaCapa = true
		var lines []string
		for end := false; !end; {
			if len(lines) >= maxReplyLines {
				return fail(pr.p, "the CAPA reply is longer than %d lines", maxReplyLines)
			}
			if l, err = pr.line("reading the CAPA list"); err != nil {
				return err
			}
			if l == "." {
				end = true
			} else {
				lines = append(lines, l)
			}
		}
		if !hasKeyword(lines, "STLS") {
			return notOffered(pr.p, "the CAPA list has no STLS: %s", quote(strings.Join(lines, " ")))
		}
	case strings.HasPrefix(l, "-ERR"):
		// A server without CAPA may still know STLS: try it.
	default:
		return fail(pr.p, "not a POP3 reply to CAPA: %s", quote(l))
	}
	if err := pr.send("sending STLS", "STLS\r\n"); err != nil {
		return err
	}
	if l, err = pr.line("reading the STLS reply"); err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(l, "+OK"):
		return pr.done()
	case !viaCapa && strings.HasPrefix(l, "-ERR"):
		return notOffered(pr.p, "the server has neither CAPA nor STLS: %s", quote(l))
	default:
		return fail(pr.p, "STLS was refused although it is advertised: %s", quote(l))
	}
}

func ftpUpgrade(pr *peer, _ string) error {
	rp, err := pr.coded("reading the greeting")
	if err != nil {
		return err
	}
	if rp.code != 220 {
		return fail(pr.p, "the server did not greet with 220: %d %s", rp.code, quote(rp.text()))
	}
	if err := pr.send("sending AUTH TLS", "AUTH TLS\r\n"); err != nil {
		return err
	}
	if rp, err = pr.coded("reading the AUTH TLS reply"); err != nil {
		return err
	}
	switch rp.code {
	case 234:
		return pr.done()
	case 500, 502, 504, 530, 534: // not understood, not implemented, or refused by policy
		return notOffered(pr.p, "AUTH TLS was not accepted: %d %s", rp.code, quote(rp.text()))
	default:
		return fail(pr.p, "AUTH TLS failed: %d %s", rp.code, quote(rp.text()))
	}
}

// sslRequestCode is the PostgreSQL SSLRequest code, 1234<<16 | 5679.
const sslRequestCode = 80877103

func pgUpgrade(pr *peer, _ string) error {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:], 8)
	binary.BigEndian.PutUint32(req[4:], sslRequestCode)
	if _, err := pr.c.Write(req[:]); err != nil {
		return &Error{Proto: pr.p, Msg: "sending SSLRequest", Err: err}
	}
	b, err := pr.br.ReadByte()
	if err != nil {
		return &Error{Proto: pr.p, Msg: "reading the SSLRequest answer", Err: err}
	}
	switch b {
	case 'S':
		return pr.done()
	case 'N':
		return notOffered(pr.p, "the server answered the SSLRequest with N: SSL is off")
	case 'E':
		return notOffered(pr.p, "the server answered the SSLRequest with an error message: it does not support SSL")
	default:
		return fail(pr.p, "unexpected answer to the SSLRequest: byte 0x%02x", b)
	}
}

// rdpUpgrade performs the MS-RDPBCGR X.224 Connection Request/Confirm handshake
// requesting TLS (PROTOCOL_SSL | PROTOCOL_HYBRID). On success, TLS starts at
// the next byte on the wire.
func rdpUpgrade(pr *peer, _ string) error {
	// TPKT v3 (4 bytes) + X.224 Connection Request (7 bytes) + RDP_NEG_REQ (8 bytes).
	// requestedProtocols = PROTOCOL_SSL (0x01) | PROTOCOL_HYBRID (0x02).
	req := [19]byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00,
		0x03, 0x00, 0x00, 0x00,
	}
	if _, err := pr.c.Write(req[:]); err != nil {
		return &Error{Proto: pr.p, Msg: "sending X.224 Connection Request", Err: err}
	}
	var hdr [4]byte
	if _, err := io.ReadFull(pr.br, hdr[:]); err != nil {
		return &Error{Proto: pr.p, Msg: "reading the TPKT header", Err: err}
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		return fail(pr.p, "not a TPKT v3 header: 0x%02x 0x%02x", hdr[0], hdr[1])
	}
	length := int(binary.BigEndian.Uint16(hdr[2:4]))
	if length < 11 || length > maxLine {
		return fail(pr.p, "invalid TPKT length %d", length)
	}
	body := make([]byte, length-4)
	if _, err := io.ReadFull(pr.br, body); err != nil {
		return &Error{Proto: pr.p, Msg: "reading the X.224 Connection Confirm", Err: err}
	}
	if body[1] != 0xd0 {
		return fail(pr.p, "expected X.224 Connection Confirm (0xd0), got 0x%02x", body[1])
	}
	if length == 11 {
		return notOffered(pr.p, "the server replied without RDP_NEG_RSP (Standard RDP Security only)")
	}
	if length < 19 {
		return fail(pr.p, "truncated RDP negotiation response (%d bytes)", length)
	}
	negType := body[7]
	negLen := binary.LittleEndian.Uint16(body[9:11])
	if negLen != 8 {
		return fail(pr.p, "unexpected RDP negotiation structure length %d", negLen)
	}
	val := binary.LittleEndian.Uint32(body[11:15])
	switch negType {
	case 0x02: // TYPE_RDP_NEG_RSP
		switch val {
		case 0x01, 0x02, 0x08: // PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX
			return pr.done()
		case 0x00: // PROTOCOL_RDP
			return notOffered(pr.p, "the server selected Standard RDP Security (PROTOCOL_RDP), not TLS")
		default:
			return fail(pr.p, "unexpected RDP selectedProtocol 0x%08x", val)
		}
	case 0x03: // TYPE_RDP_NEG_FAILURE
		switch val {
		case 0x02: // SSL_NOT_ALLOWED_BY_SERVER: the server runs Standard RDP Security only
			return notOffered(pr.p, "the server refused TLS (SSL_NOT_ALLOWED_BY_SERVER): Standard RDP Security only")
		case 0x03: // SSL_CERT_NOT_ON_SERVER
			return notOffered(pr.p, "the server has no certificate for TLS (SSL_CERT_NOT_ON_SERVER)")
		default:
			// SSL_REQUIRED_BY_SERVER (1) and HYBRID_REQUIRED_BY_SERVER (5)
			// cannot answer a request that offers both; INCONSISTENT_FLAGS (4)
			// and SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER (6) are about the
			// request, not about TLS being absent. None of them is a refusal.
			return fail(pr.p, "RDP negotiation failed with code 0x%08x", val)
		}
	default:
		return fail(pr.p, "unexpected RDP negotiation type 0x%02x", negType)
	}
}
