package starttls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/neterr"
)

var (
	certOnce sync.Once
	testCert tls.Certificate
)

func cert(t *testing.T) tls.Certificate {
	t.Helper()
	certOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "pqprobe-test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		testCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	})
	return testCert
}

// script drives the server side of one connection.
type script struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func (s *script) say(text string) {
	if _, err := io.WriteString(s.c, text); err != nil {
		s.t.Errorf("server write: %v", err)
	}
}

// want reads one line from the client and compares it, without the line ending.
func (s *script) want(line string) {
	s.t.Helper()
	got, err := s.br.ReadString('\n')
	if err != nil {
		s.t.Errorf("server: waiting for %q: %v", line, err)
		return
	}
	if strings.TrimRight(got, "\r\n") != line {
		s.t.Errorf("server: client sent %q, want %q", got, line)
	}
}

func (s *script) wantBytes(want []byte) {
	s.t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s.br, got); err != nil {
		s.t.Errorf("server: reading %d bytes: %v", len(want), err)
		return
	}
	if !bytes.Equal(got, want) {
		s.t.Errorf("server: client sent % x, want % x", got, want)
	}
}

// serveTLS hands the connection to a TLS server and finishes the handshake.
func (s *script) serveTLS() {
	tc := tls.Server(s.c, &tls.Config{Certificates: []tls.Certificate{cert(s.t)}})
	if err := tc.Handshake(); err != nil {
		s.t.Errorf("server TLS handshake: %v", err)
	}
}

// drain blocks until the client closes the connection.
func (s *script) drain() { _, _ = io.Copy(io.Discard, s.c) }

// serve runs handler for every connection to a loopback listener.
func serve(t *testing.T, handler func(s *script)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		l.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handler(&script{t: t, c: c, br: bufio.NewReader(c)})
			}()
		}
	}()
	return l.Addr().String()
}

func newDialer(p Protocol) *Dialer { return &Dialer{Base: &net.Dialer{}, Proto: p} }

func dialTo(p Protocol, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel() // cancelling after a successful dial must not disturb the connection
	return newDialer(p).DialContext(ctx, "tcp", addr)
}

// handshake runs a real TLS handshake on the upgraded connection: proof that the
// stream is positioned exactly at the ClientHello and that hybrid TLS works on it.
func handshake(t *testing.T, conn net.Conn) {
	t.Helper()
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}) //nolint:gosec
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake after the upgrade: %v", err)
	}
	if got := tc.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Errorf("negotiated group %v, want X25519MLKEM768", got)
	}
}

func TestDialogues(t *testing.T) {
	smtpHello := func(s *script) {
		s.say("220 mx.example ESMTP ready\r\n")
		s.want("EHLO pqprobe.invalid")
	}
	imapHello := func(s *script) {
		s.say("* OK [CAPABILITY IMAP4rev1] ready\r\n")
		s.want("a001 CAPABILITY")
	}
	pop3Hello := func(s *script) {
		s.say("+OK POP3 ready\r\n")
		s.want("CAPA")
	}
	ftpHello := func(s *script) {
		s.say("220-Welcome\r\n a free text line without the code\r\n220 Ready\r\n")
		s.want("AUTH TLS")
	}
	pgRequest := func(s *script) { s.wantBytes([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}) }
	rdpRequest := func(s *script) {
		s.wantBytes([]byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x08, 0x00,
			0x03, 0x00, 0x00, 0x00,
		})
	}
	rdpReply := func(s *script, negType byte, val byte) {
		_, err := s.c.Write([]byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			negType, 0x00, 0x08, 0x00,
			val, 0x00, 0x00, 0x00,
		})
		if err != nil {
			s.t.Errorf("server write: %v", err)
		}
	}

	cases := []struct {
		name       string
		proto      Protocol
		server     func(s *script)
		ok         bool   // the upgrade succeeds and a TLS handshake follows
		notOffered bool   // the error matches ErrNotOffered
		msg        string // substring of the error
	}{
		{name: "smtp", proto: SMTP, ok: true, server: func(s *script) {
			smtpHello(s)
			s.say("250-mx.example\r\n250-PIPELINING\r\n250-starttls\r\n250 8BITMIME\r\n")
			s.want("STARTTLS")
			s.say("220 2.0.0 Ready to start TLS\r\n")
			s.serveTLS()
		}},
		{name: "smtp multi-line greeting", proto: SMTP, ok: true, server: func(s *script) {
			s.say("220-mx.example ESMTP\r\n220-second line\r\n220 ready\r\n")
			s.want("EHLO pqprobe.invalid")
			s.say("250-mx.example\r\n250 STARTTLS\r\n")
			s.want("STARTTLS")
			s.say("220 go ahead\r\n")
			s.serveTLS()
		}},
		{name: "smtp capability missing", proto: SMTP, notOffered: true, msg: "no STARTTLS capability", server: func(s *script) {
			smtpHello(s)
			s.say("250-mx.example\r\n250 8BITMIME\r\n")
			s.drain()
		}},
		{name: "smtp capability must be a keyword, not a substring", proto: SMTP, notOffered: true, server: func(s *script) {
			smtpHello(s)
			s.say("250-mx.example\r\n250 X-NOSTARTTLS here\r\n")
			s.drain()
		}},
		{name: "smtp EHLO not implemented", proto: SMTP, notOffered: true, msg: "502", server: func(s *script) {
			smtpHello(s)
			s.say("502 5.5.1 command not implemented\r\n")
			s.drain()
		}},
		{name: "smtp EHLO refused is not proof of absence", proto: SMTP, msg: "EHLO was refused", server: func(s *script) {
			smtpHello(s)
			s.say("554 5.7.1 client host blocked\r\n")
			s.drain()
		}},
		{name: "smtp greeting 554", proto: SMTP, msg: "554", server: func(s *script) {
			s.say("554 no SMTP service here\r\n")
			s.drain()
		}},
		{name: "smtp greeting 421", proto: SMTP, msg: "421", server: func(s *script) {
			s.say("421 4.3.2 service shutting down\r\n")
			s.drain()
		}},
		{name: "smtp STARTTLS refused although advertised", proto: SMTP, msg: "454", server: func(s *script) {
			smtpHello(s)
			s.say("250-mx.example\r\n250 STARTTLS\r\n")
			s.want("STARTTLS")
			s.say("454 4.7.0 TLS not available due to temporary reason\r\n")
			s.drain()
		}},
		{name: "smtp injected data after the reply", proto: SMTP, msg: "after its reply", server: func(s *script) {
			smtpHello(s)
			s.say("250-mx.example\r\n250 STARTTLS\r\n")
			s.want("STARTTLS")
			s.say("220 Ready\r\n250 injected\r\n")
			s.drain()
		}},
		{name: "smtp not a numeric reply", proto: SMTP, msg: "not a numeric reply", server: func(s *script) {
			s.say("hello there\r\n")
			s.drain()
		}},
		{name: "imap", proto: IMAP, ok: true, server: func(s *script) {
			imapHello(s)
			s.say("* CAPABILITY IMAP4rev1 starttls LOGINDISABLED\r\n* ID NIL\r\na001 OK done\r\n")
			s.want("a002 STARTTLS")
			s.say("a002 OK Begin TLS negotiation now\r\n")
			s.serveTLS()
		}},
		{name: "imap capability missing", proto: IMAP, notOffered: true, msg: "no STARTTLS", server: func(s *script) {
			imapHello(s)
			s.say("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na001 OK done\r\n")
			s.drain()
		}},
		{name: "imap PREAUTH", proto: IMAP, msg: "PREAUTH", server: func(s *script) {
			s.say("* PREAUTH ready\r\n")
			s.drain()
		}},
		{name: "imap BYE", proto: IMAP, msg: "not an IMAP greeting", server: func(s *script) {
			s.say("* BYE go away\r\n")
			s.drain()
		}},
		{name: "imap CAPABILITY refused", proto: IMAP, msg: "CAPABILITY was refused", server: func(s *script) {
			imapHello(s)
			s.say("a001 BAD unknown command\r\n")
			s.drain()
		}},
		{name: "imap STARTTLS refused", proto: IMAP, msg: "STARTTLS was refused", server: func(s *script) {
			imapHello(s)
			s.say("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK done\r\n")
			s.want("a002 STARTTLS")
			s.say("a002 NO TLS not available\r\n")
			s.drain()
		}},
		{name: "pop3", proto: POP3, ok: true, server: func(s *script) {
			pop3Hello(s)
			s.say("+OK Capability list follows\r\nTOP\r\nstls\r\n.\r\n")
			s.want("STLS")
			s.say("+OK Begin TLS negotiation\r\n")
			s.serveTLS()
		}},
		{name: "pop3 STLS missing", proto: POP3, notOffered: true, msg: "no STLS", server: func(s *script) {
			pop3Hello(s)
			s.say("+OK\r\nTOP\r\nUIDL\r\n.\r\n")
			s.drain()
		}},
		{name: "pop3 without CAPA but with STLS", proto: POP3, ok: true, server: func(s *script) {
			pop3Hello(s)
			s.say("-ERR unknown command\r\n")
			s.want("STLS")
			s.say("+OK go\r\n")
			s.serveTLS()
		}},
		{name: "pop3 without CAPA and without STLS", proto: POP3, notOffered: true, server: func(s *script) {
			pop3Hello(s)
			s.say("-ERR unknown command\r\n")
			s.want("STLS")
			s.say("-ERR unknown command\r\n")
			s.drain()
		}},
		{name: "pop3 STLS refused although advertised", proto: POP3, msg: "STLS was refused", server: func(s *script) {
			pop3Hello(s)
			s.say("+OK\r\nSTLS\r\n.\r\n")
			s.want("STLS")
			s.say("-ERR TLS not available now\r\n")
			s.drain()
		}},
		{name: "pop3 greeting -ERR", proto: POP3, msg: "+OK", server: func(s *script) {
			s.say("-ERR go away\r\n")
			s.drain()
		}},
		{name: "ftp", proto: FTP, ok: true, server: func(s *script) {
			ftpHello(s)
			s.say("234 Proceed with negotiation\r\n")
			s.serveTLS()
		}},
		{name: "ftp 534", proto: FTP, notOffered: true, msg: "534", server: func(s *script) {
			ftpHello(s)
			s.say("534 Request denied for policy reasons\r\n")
			s.drain()
		}},
		{name: "ftp 530 before login", proto: FTP, notOffered: true, server: func(s *script) {
			ftpHello(s)
			s.say("530 Please login with USER and PASS\r\n")
			s.drain()
		}},
		{name: "ftp 502", proto: FTP, notOffered: true, server: func(s *script) {
			ftpHello(s)
			s.say("502 Command not implemented\r\n")
			s.drain()
		}},
		{name: "ftp temporary failure is not proof of absence", proto: FTP, msg: "431", server: func(s *script) {
			ftpHello(s)
			s.say("431 Necessary security resource unavailable\r\n")
			s.drain()
		}},
		{name: "ftp greeting 421", proto: FTP, msg: "421", server: func(s *script) {
			s.say("421 Service not available\r\n")
			s.drain()
		}},
		{name: "postgres", proto: Postgres, ok: true, server: func(s *script) {
			pgRequest(s)
			s.say("S")
			s.serveTLS()
		}},
		{name: "postgres N", proto: Postgres, notOffered: true, msg: "SSL is off", server: func(s *script) {
			pgRequest(s)
			s.say("N")
			s.drain()
		}},
		{name: "postgres E", proto: Postgres, notOffered: true, server: func(s *script) {
			pgRequest(s)
			s.say("E")
			s.drain()
		}},
		{name: "postgres unexpected byte", proto: Postgres, msg: "0x58", server: func(s *script) {
			pgRequest(s)
			s.say("X")
			s.drain()
		}},
		{name: "postgres injected bytes after S", proto: Postgres, msg: "after its reply", server: func(s *script) {
			pgRequest(s)
			s.say("SXYZ")
			s.drain()
		}},
		{name: "rdp PROTOCOL_SSL", proto: RDP, ok: true, server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x02, 0x01)
			s.serveTLS()
		}},
		{name: "rdp PROTOCOL_HYBRID", proto: RDP, ok: true, server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x02, 0x02)
			s.serveTLS()
		}},
		{name: "rdp Standard RDP Security", proto: RDP, notOffered: true, msg: "PROTOCOL_RDP", server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x02, 0x00)
			s.drain()
		}},
		{name: "rdp legacy 11-byte confirm", proto: RDP, notOffered: true, msg: "Standard RDP Security", server: func(s *script) {
			rdpRequest(s)
			_, _ = s.c.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00})
			s.drain()
		}},
		{name: "rdp SSL_NOT_ALLOWED_BY_SERVER", proto: RDP, notOffered: true, msg: "SSL_NOT_ALLOWED_BY_SERVER", server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x03, 0x02)
			s.drain()
		}},
		{name: "rdp SSL_CERT_NOT_ON_SERVER", proto: RDP, notOffered: true, msg: "SSL_CERT_NOT_ON_SERVER", server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x03, 0x03)
			s.drain()
		}},
		{name: "rdp HYBRID_REQUIRED_BY_SERVER", proto: RDP, msg: "0x00000005", server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x03, 0x05)
			s.drain()
		}},
		// INCONSISTENT_FLAGS objects to the request; it says nothing about TLS
		// being absent, so it is not a refusal (no false classical posture).
		{name: "rdp INCONSISTENT_FLAGS is not a refusal", proto: RDP, msg: "0x00000004", server: func(s *script) {
			rdpRequest(s)
			rdpReply(s, 0x03, 0x04)
			s.drain()
		}},
		{name: "rdp injected bytes after confirm", proto: RDP, msg: "after its reply", server: func(s *script) {
			rdpRequest(s)
			// One write, like the other injection cases: the bytes must be on
			// the wire with the confirm, or the client may finish first.
			s.say("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x01\x00\x00\x00EXTRA")
			s.drain()
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := serve(t, c.server)
			conn, err := dialTo(c.proto, addr)
			if c.ok {
				if err != nil {
					t.Fatalf("upgrade failed: %v", err)
				}
				defer conn.Close()
				handshake(t, conn)
				return
			}
			if err == nil {
				conn.Close()
				t.Fatal("upgrade succeeded, want an error")
			}
			var se *Error
			if !errors.As(err, &se) || se.Proto != c.proto {
				t.Fatalf("error %T %v is not a *starttls.Error for %s", err, err, c.proto)
			}
			if got := errors.Is(err, ErrNotOffered); got != c.notOffered {
				t.Errorf("errors.Is(ErrNotOffered) = %v, want %v (%v)", got, c.notOffered, err)
			}
			if c.msg != "" && !strings.Contains(err.Error(), c.msg) {
				t.Errorf("error %q lacks %q", err, c.msg)
			}
		})
	}
}

func TestCustomEHLOName(t *testing.T) {
	addr := serve(t, func(s *script) {
		s.say("220 hi\r\n")
		s.want("EHLO scanner.example.org")
		s.say("250-hi\r\n250 STARTTLS\r\n")
		s.want("STARTTLS")
		s.say("220 go\r\n")
		s.serveTLS()
	})
	d := &Dialer{Base: &net.Dialer{}, Proto: SMTP, Helo: "scanner.example.org"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	handshake(t, conn)
}

type failingDialer struct{ called bool }

func (d *failingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.called = true
	return nil, errors.New("must not be called")
}

func TestInvalidEHLONameIsRejectedBeforeDialing(t *testing.T) {
	for _, helo := range []string{"a b", "bad\r\nRCPT TO:<x@y>", "tab\there", "nul\x00", "café", "del\x7f"} {
		base := &failingDialer{}
		d := &Dialer{Base: base, Proto: SMTP, Helo: helo}
		_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
		if err == nil || base.called {
			t.Errorf("EHLO name %q: err %v, dialed %v", helo, err, base.called)
		}
		if err != nil && strings.ContainsAny(err.Error(), "\r\n\x00\x7f") {
			t.Errorf("EHLO name %q leaked into the error: %q", helo, err)
		}
	}
	for _, ok := range []string{"pqprobe.invalid", "mail.example.org", "[IPv6:2001:db8::1]", "192.0.2.1"} {
		if !ValidHelo(ok) {
			t.Errorf("%q should be a valid EHLO name", ok)
		}
	}
}

// A connection that never came up is an *Error too, so callers can tell it from
// one the upgrade returned; the cause stays reachable and is not a refusal.
func TestBaseDialErrorKeepsItsCause(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens here any more
	_, err = dialTo(SMTP, addr)
	if err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	var se *Error
	if !errors.As(err, &se) || se.Proto != SMTP {
		t.Fatalf("error %T %v is not a *starttls.Error", err, err)
	}
	if !neterr.IsRefused(err) {
		t.Errorf("the cause is lost: %v", err)
	}
	if errors.Is(err, ErrNotOffered) {
		t.Error("a refused connection must not count as STARTTLS being absent")
	}
}

func TestUnsupportedProtocol(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	err := Upgrade(context.Background(), c1, Protocol("gopher"), "")
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("got %v", err)
	}
}

// errEOFOrReset marks a case where an end of file and a reset are both right.
var errEOFOrReset = errors.New("EOF or connection reset")

func TestServerClosingEarlyIsAnEOF(t *testing.T) {
	cases := map[string]struct {
		server func(s *script)
		want   error
	}{
		"closes at once": {func(s *script) {}, io.EOF},
		// The client's EHLO can reach the server before it closes, and closing
		// with unread data sends a reset: either answer is a dropped connection.
		"closes after greeting": {func(s *script) { s.say("220 hi\r\n") }, errEOFOrReset},
		"closes inside a line":  {func(s *script) { s.say("220 hi, I was about to") }, io.ErrUnexpectedEOF},
		"closes after the EHLO": {func(s *script) { s.say("220 hi\r\n"); s.want("EHLO pqprobe.invalid") }, io.EOF},
		"closes mid multi-line": {func(s *script) { s.say("220-hi\r\n220-more\r\n") }, io.EOF},
		// The server must read the request first: closing with unread data sends a
		// reset instead of an end of file.
		"postgres closes after the request": {func(s *script) { s.wantBytes([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}) }, io.EOF},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			proto := SMTP
			if strings.HasPrefix(name, "postgres") {
				proto = Postgres
			}
			_, err := dialTo(proto, serve(t, c.server))
			if !errors.Is(err, c.want) && !(c.want == errEOFOrReset && (errors.Is(err, io.EOF) || neterr.IsReset(err))) {
				t.Fatalf("got %v, want an error wrapping %v", err, c.want)
			}
			if errors.Is(err, ErrNotOffered) {
				t.Error("a dropped connection must not count as STARTTLS being absent")
			}
		})
	}
}

func TestHostileRepliesAreBounded(t *testing.T) {
	cases := map[string]struct {
		server func(s *script)
		msg    string
	}{
		"line without an end": {func(s *script) {
			s.say(strings.Repeat("A", 5000))
			s.drain()
		}, "longer than 4096 bytes"},
		"endless multi-line reply": {func(s *script) {
			s.say("220 hi\r\n")
			s.want("EHLO pqprobe.invalid")
			s.say(strings.Repeat("250-x\r\n", 70))
			s.drain()
		}, "longer than 64 lines"},
		"too many bytes": {func(s *script) {
			line := "220-" + strings.Repeat("a", 4000) + "\r\n"
			s.say(strings.Repeat(line, 20))
			s.drain()
		}, "more than 65536 bytes"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, err := dialTo(SMTP, serve(t, c.server))
			if err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("got %v, want %q", err, c.msg)
			}
			if errors.Is(err, ErrNotOffered) {
				t.Error("garbage is not a refusal")
			}
			if time.Since(start) > 3*time.Second {
				t.Errorf("took %v", time.Since(start))
			}
		})
	}
}

func TestServerTextIsCleanedInErrors(t *testing.T) {
	addr := serve(t, func(s *script) {
		s.say("554 \x1b]0;pwned\x07\x1b[2Jbye \u202e\u009b\r\n")
		s.drain()
	})
	_, err := dialTo(SMTP, addr)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, r := range err.Error() {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e {
			t.Fatalf("control character %U in %q", r, err)
		}
	}
	if !strings.Contains(err.Error(), "554") {
		t.Errorf("the reply code is missing: %v", err)
	}
}

func TestContextDeadlineBoundsTheDialogue(t *testing.T) {
	addr := serve(t, func(s *script) {
		s.say("220 hi\r\n")
		s.want("EHLO pqprobe.invalid")
		s.drain() // never answers
	})
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := newDialer(SMTP).DialContext(ctx, "tcp", addr)
	if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want a deadline error", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if errors.Is(err, ErrNotOffered) {
		t.Error("a timeout must not count as STARTTLS being absent")
	}
}

func TestContextCancelStopsTheDialogue(t *testing.T) {
	addr := serve(t, func(s *script) {
		s.say("220 hi\r\n")
		s.want("EHLO pqprobe.invalid")
		s.drain()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := newDialer(SMTP).DialContext(ctx, "tcp", addr)
	if err == nil {
		t.Fatal("want an error after cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v does not wrap context.Canceled", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

// After a successful upgrade neither the old connection deadline nor a later
// context cancellation may touch the connection: the TLS handshake that follows
// sets its own deadline.
func TestUpgradedConnectionOutlivesTheContext(t *testing.T) {
	addr := serve(t, func(s *script) {
		s.say("220 hi\r\n")
		s.want("EHLO pqprobe.invalid")
		s.say("250-hi\r\n250 STARTTLS\r\n")
		s.want("STARTTLS")
		s.say("220 go\r\n")
		s.wantBytes([]byte("ping"))
		s.say("pong")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	conn, err := newDialer(SMTP).DialContext(ctx, "tcp", addr)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	time.Sleep(450 * time.Millisecond) // past the context deadline
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write after the upgrade: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("read after the upgrade: %q %v", buf, err)
	}
}

func TestParseAndPorts(t *testing.T) {
	for in, want := range map[string]Protocol{
		"smtp": SMTP, "SMTP": SMTP, " imap ": IMAP, "pop3": POP3, "ftp": FTP,
		"postgres": Postgres, "PostgreSQL": Postgres, "rdp": RDP, "RDP": RDP,
	} {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "smtps", "imaps", "https", "ldap", "mysql", "\x1b[31msmtp"} {
		_, err := Parse(bad)
		if err == nil {
			t.Errorf("Parse(%q) must fail", bad)
		} else if strings.ContainsAny(err.Error(), "\x1b") {
			t.Errorf("Parse(%q) leaked a control character: %q", bad, err)
		}
	}
	ports := map[Protocol]int{SMTP: 25, IMAP: 143, POP3: 110, FTP: 21, Postgres: 5432, RDP: 3389}
	for p, port := range ports {
		if p.DefaultPort() != port {
			t.Errorf("%s default port %d, want %d", p, p.DefaultPort(), port)
		}
		if got, ok := ForPort(port); !ok || got != p {
			t.Errorf("ForPort(%d) = %q, %v", port, got, ok)
		}
	}
	if got, ok := ForPort(587); !ok || got != SMTP {
		t.Errorf("ForPort(587) = %q, %v; submission is SMTP", got, ok)
	}
	for _, implicit := range []int{465, 993, 995, 990, 443, 22, 636, 0, 8080} {
		if p, ok := ForPort(implicit); ok {
			t.Errorf("ForPort(%d) = %q: implicit-TLS and unrelated ports must not map to a STARTTLS protocol", implicit, p)
		}
	}
	if len(Protocols()) != len(ports) {
		t.Errorf("Protocols() = %v", Protocols())
	}
	if Protocol("x").DefaultPort() != 0 {
		t.Error("unknown protocol must have port 0")
	}
}

func TestErrorText(t *testing.T) {
	e := notOffered(SMTP, "no capability")
	if e.Error() != "starttls smtp: no capability" {
		t.Errorf("%q", e)
	}
	w := &Error{Proto: IMAP, Msg: "reading the greeting", Err: io.EOF}
	if w.Error() != "starttls imap: reading the greeting: EOF" || !errors.Is(w, io.EOF) {
		t.Errorf("%q", w)
	}
}
