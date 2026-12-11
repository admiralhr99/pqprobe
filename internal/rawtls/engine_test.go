package rawtls

import (
	"bufio"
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
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTLS starts a crypto/tls server and returns its address.
func serveTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if tc.Handshake() != nil {
					return
				}
				_, _ = io.Copy(io.Discard, tc)
			}()
		}
	}()
	return ln.Addr().String()
}

func dialTest(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func cfg13(t *testing.T, prefs ...tls.CurveID) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS13, CurvePreferences: prefs}
}

var allCurves = []tls.CurveID{
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
}

func TestHandshakeVerifiesEveryGroup(t *testing.T) {
	addr := serveTLS(t, cfg13(t, allCurves...))
	for _, g := range []uint16{
		GroupX25519, GroupSecp256r1, GroupSecp384r1, GroupSecp521r1,
		GroupX25519MLKEM768, GroupSecp256r1MLKEM768, GroupSecp384r1MLKEM1024,
	} {
		t.Run(GroupName(g), func(t *testing.T) {
			h := Hello{ServerName: "localhost", Groups: []uint16{g}, Shares: []uint16{g}}
			out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
			if err != nil {
				t.Fatal(err)
			}
			if !out.TLS13() || out.Group != g {
				t.Fatalf("version %#x group %s, want TLS 1.3 / %s (violation %q alert %v)", out.Version, GroupName(out.Group), GroupName(g), out.Violation, out.Alert)
			}
			if out.ShareLen != LookupGroup(g).ServerShare {
				t.Errorf("server share %d bytes, want %d", out.ShareLen, LookupGroup(g).ServerShare)
			}
			if !out.KeyExchangeOK {
				t.Fatalf("server Finished did not verify: %s %s", out.FinishedErr, out.Violation)
			}
			if len(out.Chain) != 1 || out.SigScheme != SigECDSAP256SHA256 || out.SigCheck != SigCheckVerified {
				t.Errorf("chain %d certs, signature scheme %s, CertificateVerify %s (%s)", len(out.Chain), SigName(out.SigScheme), out.SigCheck, out.SigCheckErr)
			}
		})
	}
}

func TestHelloRetryRequest(t *testing.T) {
	addr := serveTLS(t, cfg13(t, tls.X25519MLKEM768, tls.X25519))
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}} // no key share: forces an HRR

	out, err := Handshake(dialTest(t, addr), h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !out.HRR || out.HRRGroup != GroupX25519MLKEM768 || !out.TLS13() || out.KeyExchangeOK {
		t.Fatalf("stop at HRR: %+v", out)
	}

	out, err = Handshake(dialTest(t, addr), h, Options{FollowHRR: true, VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if !out.HRR || !out.KeyExchangeOK || out.Group != GroupX25519MLKEM768 {
		t.Fatalf("follow HRR: ok=%v group=%s violation=%q finished=%q", out.KeyExchangeOK, GroupName(out.Group), out.Violation, out.FinishedErr)
	}
}

func TestServerGroupSelection(t *testing.T) {
	hy, x := GroupX25519MLKEM768, GroupX25519
	for _, tc := range []struct {
		name  string
		prefs []tls.CurveID
		want  uint16
	}{
		// crypto/tls ignores the order of CurvePreferences (Go >= 1.24) and ranks groups
		// itself, hybrids first, so list order cannot make it prefer classical.
		{"hybrid enabled", []tls.CurveID{tls.X25519, tls.X25519MLKEM768}, hy},
		{"hybrid not enabled", []tls.CurveID{tls.X25519}, x},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveTLS(t, cfg13(t, tc.prefs...))
			for _, order := range [][]uint16{{hy, x}, {x, hy}} {
				out, err := Handshake(dialTest(t, addr), Hello{ServerName: "localhost", Groups: order, Shares: order}, Options{})
				if err != nil {
					t.Fatal(err)
				}
				if out.Group != tc.want {
					t.Errorf("client order %v: server chose %s, want %s", order, GroupName(out.Group), GroupName(tc.want))
				}
			}
		})
	}
}

func TestAlertIsReportedNotErrored(t *testing.T) {
	addr := serveTLS(t, cfg13(t, tls.CurveP256))
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}, Shares: []uint16{GroupX25519MLKEM768}}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Alert == nil || !out.Alert.Refuses() {
		t.Fatalf("want a refusing alert, got %+v", out)
	}
}

func TestTLS12ServerIsDetected(t *testing.T) {
	c := cfg13(t)
	c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	addr := serveTLS(t, c)
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519}, Shares: []uint16{GroupX25519}}

	// A TLS 1.3-only hello gets a protocol_version alert from a TLS 1.2 server.
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.TLS13() || out.Alert == nil || out.Alert.Desc != 70 {
		t.Fatalf("want a protocol_version alert, got %+v", out)
	}

	// Offering TLS 1.2 as well makes the server answer with a TLS 1.2 ServerHello.
	h.Versions = []uint16{versionTLS13, VersionTLS12}
	out, err = Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.TLS13() || out.Version != VersionTLS12 || !out.Answered() {
		t.Fatalf("want a TLS 1.2 ServerHello, got %+v", out)
	}
}

func TestPaddedClientHello(t *testing.T) {
	addr := serveTLS(t, cfg13(t))
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519}, Shares: []uint16{GroupX25519}, PadTo: 3000}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.CHBytes != 3000 || !out.KeyExchangeOK {
		t.Fatalf("ClientHello %d bytes, key exchange ok=%v", out.CHBytes, out.KeyExchangeOK)
	}
}

func TestSplitRecordClientHello(t *testing.T) {
	addr := serveTLS(t, cfg13(t))
	h := Hello{
		ServerName:     "localhost",
		Groups:         []uint16{GroupX25519},
		Shares:         []uint16{GroupX25519},
		PadTo:          1900,
		MaxRecordBytes: 512,
	}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.CHBytes != 1900 || !out.KeyExchangeOK {
		t.Fatalf("split ClientHello %d bytes, key exchange ok=%v", out.CHBytes, out.KeyExchangeOK)
	}
}

// The hello must leave as the records asked for: a server reassembles either
// way, so an accepted handshake alone does not show that it was split.
func TestSplitRecordClientHelloOnTheWire(t *testing.T) {
	for _, c := range []struct {
		maxRec int
		want   []int
	}{
		{512, []int{512, 512, 512, 364}},
		{0, []int{1900}},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan []int, 1)
		go func() {
			var lens []int
			defer func() { got <- lens }()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			total, msg := 0, -1
			for msg < 0 || total < msg {
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != recHandshake {
					return
				}
				body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				if msg < 0 && len(body) >= 4 {
					msg = 4 + (int(body[1])<<16 | int(body[2])<<8 | int(body[3]))
				}
				lens = append(lens, len(body))
				total += len(body)
			}
		}()
		h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519}, Shares: []uint16{GroupX25519}, PadTo: 1900, MaxRecordBytes: c.maxRec}
		_, _ = Handshake(dialTest(t, ln.Addr().String()), h, Options{})
		lens := <-got
		_ = ln.Close()
		ok := len(lens) == len(c.want)
		for i := 0; ok && i < len(c.want); i++ {
			ok = lens[i] == c.want[i]
		}
		if !ok {
			t.Errorf("MaxRecordBytes %d: records on the wire %v, want %v", c.maxRec, lens, c.want)
		}
	}
}

func TestLegacyVersionProbe(t *testing.T) {
	old := cfg13(t)
	old.MinVersion, old.MaxVersion = tls.VersionTLS10, tls.VersionTLS12
	addr := serveTLS(t, old)
	for _, v := range []uint16{VersionTLS10, VersionTLS11} {
		out, err := ProbeVersion(dialTest(t, addr), v, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		if !out.Accepted || out.ServerVersion != v {
			t.Errorf("%s: %+v", VersionName(v), out)
		}
	}

	strict := cfg13(t)
	strict.MinVersion = tls.VersionTLS12
	out, err := ProbeVersion(dialTest(t, serveTLS(t, strict)), VersionTLS10, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if out.Accepted || out.Alert == nil || out.Alert.Desc != 70 {
		t.Fatalf("TLS 1.2+ server: want protocol_version alert, got %+v", out)
	}
}

func TestTransportErrorKinds(t *testing.T) {
	plain := func(handle func(net.Conn)) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handle(c)
			}
		}()
		return ln.Addr().String()
	}
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519}, Shares: []uint16{GroupX25519}}

	t.Run("not TLS", func(t *testing.T) {
		addr := plain(func(c net.Conn) {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			time.Sleep(200 * time.Millisecond)
			_ = c.Close()
		})
		_, err := Handshake(dialTest(t, addr), h, Options{})
		if !errors.Is(err, ErrNotTLS) || Classify(err) != KindNotTLS {
			t.Fatalf("got %v (%v)", err, Classify(err))
		}
	})
	t.Run("timeout", func(t *testing.T) {
		addr := plain(func(c net.Conn) { time.Sleep(2 * time.Second); _ = c.Close() })
		conn := dialTest(t, addr)
		_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
		_, err := Handshake(conn, h, Options{})
		if Classify(err) != KindTimeout {
			t.Fatalf("got %v (%v)", err, Classify(err))
		}
	})
	t.Run("closed", func(t *testing.T) {
		addr := plain(func(c net.Conn) {
			br := bufio.NewReader(c)
			_, _, _, _ = readRecord(br) // consume the ClientHello, then hang up quietly
			_ = c.Close()
		})
		_, err := Handshake(dialTest(t, addr), h, Options{})
		if k := Classify(err); k != KindClosed && k != KindReset {
			t.Fatalf("got %v (%v)", err, k)
		}
	})
}

func fakeServerHello(group uint16, share []byte) []byte {
	var b builder
	b.u8(hsServerHello)
	b.vec24(func() {
		b.u16(0x0303)
		b.raw(make([]byte, 32))
		b.vec8(func() { b.raw(make([]byte, 32)) })
		b.u16(SuiteAES128GCMSHA256)
		b.u8(0)
		b.vec16(func() {
			b.ext(extSupportedVersions, func() { b.u16(versionTLS13) })
			b.ext(extKeyShare, func() {
				b.u16(group)
				b.vec16(func() { b.raw(share) })
			})
		})
	})
	return tlsRecord(recHandshake, 0x0303, b.b)
}

func TestMalformedServerShares(t *testing.T) {
	serve := func(reply []byte) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _, _, _ = readRecord(bufio.NewReader(c))
			_, _ = c.Write(reply)
			time.Sleep(300 * time.Millisecond)
		}()
		return ln.Addr().String()
	}
	hy := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}, Shares: []uint16{GroupX25519MLKEM768}}

	t.Run("wrong length", func(t *testing.T) {
		out, err := Handshake(dialTest(t, serve(fakeServerHello(GroupX25519MLKEM768, make([]byte, 100)))), hy, Options{VerifyFinished: true})
		if err != nil || out.ShareErr == "" || out.ShareLen != 100 || out.KeyExchangeOK {
			t.Fatalf("err=%v %+v", err, out)
		}
	})
	t.Run("right length, invalid point", func(t *testing.T) {
		out, err := Handshake(dialTest(t, serve(fakeServerHello(GroupX25519MLKEM768, make([]byte, 1120)))), hy, Options{VerifyFinished: true})
		if err != nil || out.ShareErr == "" || out.KeyExchangeOK {
			t.Fatalf("err=%v %+v", err, out)
		}
	})
	t.Run("group without a client share", func(t *testing.T) {
		out, err := Handshake(dialTest(t, serve(fakeServerHello(GroupX25519, make([]byte, 32)))), hy, Options{VerifyFinished: true})
		if err != nil || out.Violation == "" {
			t.Fatalf("err=%v %+v", err, out)
		}
	})
}

func TestParseHelloRetryRequest(t *testing.T) {
	var b builder
	b.u16(0x0303)
	b.raw(hrrRandom[:])
	b.vec8(func() {})
	b.u16(SuiteAES256GCMSHA384)
	b.u8(0)
	b.vec16(func() {
		b.ext(extSupportedVersions, func() { b.u16(versionTLS13) })
		b.ext(extKeyShare, func() { b.u16(GroupX25519MLKEM768) })
		b.ext(extCookie, func() { b.vec16(func() { b.raw([]byte{1, 2, 3}) }) })
	})
	sh, err := parseServerHello(b.b)
	if err != nil {
		t.Fatal(err)
	}
	if !sh.isHRR || sh.group != GroupX25519MLKEM768 || sh.hasShare || len(sh.cookie) != 3 || sh.suite != SuiteAES256GCMSHA384 {
		t.Fatalf("%+v", sh)
	}
	if _, err := parseServerHello(b.b[:20]); err == nil {
		t.Fatal("truncated ServerHello parsed")
	}
}

func TestGroupTable(t *testing.T) {
	// RFC 10024 lengths.
	for g, want := range map[uint16][2]int{
		GroupX25519MLKEM768:        {1216, 1120},
		GroupSecp256r1MLKEM768:     {1249, 1153},
		GroupSecp384r1MLKEM1024:    {1665, 1665},
		GroupMLKEM512:              {800, 768},
		GroupX25519Kyber768Draft00: {1216, 1120},
	} {
		got := LookupGroup(g)
		if got.ClientShare != want[0] || got.ServerShare != want[1] {
			t.Errorf("%s: %d/%d, want %d/%d", got.Name, got.ClientShare, got.ServerShare, want[0], want[1])
		}
		ks, err := newKeyShare(g)
		if err != nil {
			t.Fatal(err)
		}
		if len(ks.public) != want[0] {
			t.Errorf("%s: generated client share is %d bytes, want %d", got.Name, len(ks.public), want[0])
		}
	}
	if !IsPQ(GroupMLKEM768) || IsPQ(GroupX25519) || LookupGroup(0x1234).Class != ClassUnknown {
		t.Error("classification")
	}
	// Groups with no private key behind the share are probe-only.
	for _, g := range []uint16{GroupMLKEM512, GroupX25519Kyber768Draft00} {
		ks, err := newKeyShare(g)
		if err != nil || !ks.probeOnly || !ProbeOnly(g) || !LookupGroup(g).CanProbe {
			t.Fatalf("%s: %v %+v", GroupName(g), err, ks)
		}
		if _, err := ks.derive(make([]byte, LookupGroup(g).ServerShare)); !errors.Is(err, errProbeOnly) {
			t.Errorf("%s: derive = %v, want errProbeOnly", GroupName(g), err)
		}
	}
	if ProbeOnly(GroupMLKEM768) || ProbeOnly(GroupX25519MLKEM768) || ProbeOnly(GroupX25519) {
		t.Error("ProbeOnly is true for a group with a real key exchange")
	}
	if _, err := newKeyShare(0x1234); !errors.Is(err, ErrUnsupportedGroup) {
		t.Errorf("unknown group: %v", err)
	}
}

func TestLegacyProbeCoalescedRecordAndSSL3NoExtensions(t *testing.T) {
	// SSL 3.0 ClientHello must not carry a TLS extensions vector.
	var rnd [32]byte
	ch := buildLegacyHello(VersionSSL30, "example.com", rnd)
	r := &reader{b: ch[4:]}
	if v := r.u16(); v != VersionSSL30 {
		t.Fatalf("version %#x, want SSL 3.0", v)
	}
	r.take(32) // random
	r.vec8()   // session_id
	r.vec16()  // cipher_suites
	r.vec8()   // compression_methods
	if r.bad || !r.empty() {
		t.Fatalf("SSL 3.0 ClientHello has trailing bytes (%d left, bad=%v)", len(r.b), r.bad)
	}

	// A legacy ServerHello with no extensions coalesced with a Certificate
	// message in the same TLS record must still parse as accepted.
	var sh builder
	sh.u8(hsServerHello)
	sh.vec24(func() {
		sh.u16(VersionTLS10)
		sh.raw(make([]byte, 32))
		sh.vec8(func() {})
		sh.u16(0x002f)
		sh.u8(0)
	})
	var cert builder
	cert.u8(hsCertificate)
	cert.vec24(func() { cert.raw([]byte{0, 0, 0}) })
	coalesced := tlsRecord(recHandshake, VersionTLS10, append(sh.b, cert.b...))

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _, _, _ = readRecord(bufio.NewReader(c2))
		_, _ = c2.Write(coalesced)
	}()
	out, err := ProbeVersion(c1, VersionTLS10, "localhost")
	if err != nil {
		t.Fatalf("ProbeVersion: %v", err)
	}
	if !out.Accepted || out.ServerVersion != VersionTLS10 {
		t.Fatalf("got %+v, want TLS 1.0 accepted", out)
	}
}
