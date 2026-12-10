package rawtls

import (
	"bytes"
	"compress/zlib"
	"io"
	"net"
	"testing"
	"time"
)

// fuzzServer is a connection whose peer answers anything with data and hangs up.
func fuzzServer(data []byte) net.Conn {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		go func() { _, _ = io.Copy(io.Discard, s) }()
		_, _ = s.Write(data)
	}()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	return c
}

func handshakeSeeds(f *testing.F) {
	f.Add(fakeServerHello(GroupX25519MLKEM768, make([]byte, 1120)), true, true)
	f.Add(fakeServerHello(GroupX25519, make([]byte, 32)), true, false)
	f.Add(fakeServerHello(GroupMLKEM512, make([]byte, 768)), false, false)
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40}, false, false)                // handshake_failure alert
	f.Add([]byte{22, 3, 3, 0xff, 0xff, 2, 0, 0, 4, 3, 3}, true, true) // oversized record header
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"), false, false)
}

// Whatever a server sends, the engine returns an outcome without panicking,
// and bytes that were not produced by a real handshake never verify.
func FuzzHandshake(f *testing.F) {
	handshakeSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte, verify, hrr bool) {
		conn := fuzzServer(data)
		defer conn.Close()
		h := Hello{ServerName: "fuzz.test", Groups: []uint16{GroupX25519MLKEM768, GroupX25519, GroupMLKEM512},
			Shares: []uint16{GroupX25519MLKEM768, GroupMLKEM512}}
		out, _ := Handshake(conn, h, Options{VerifyFinished: verify, FollowHRR: hrr})
		if out == nil {
			t.Fatal("nil outcome")
		}
		if out.KeyExchangeOK {
			t.Fatalf("fuzzed bytes verified a handshake: %+v", out)
		}
	})
}

func FuzzProbeVersion(f *testing.F) {
	f.Add([]byte{22, 3, 1, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{21, 3, 1, 0, 2, 2, 70})
	f.Add([]byte{0x80, 0x10})
	f.Fuzz(func(t *testing.T, data []byte) {
		conn := fuzzServer(data)
		defer conn.Close()
		out, _ := ProbeVersion(conn, VersionTLS10, "fuzz.test")
		_ = out
	})
}

// A QUIC datagram from the server, opened with the Initial keys of a fixed
// connection ID, never panics, however it is cut or corrupted.
func FuzzQUICInitial(f *testing.F) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	sk, err := deriveInitialKeys(dcid, true)
	if err != nil {
		f.Fatal(err)
	}
	sh := appendCryptoFrame(nil, 0, []byte{2, 0, 0, 4, 3, 3, 0, 0})
	pkt, err := sealInitial(sk, dcid, dcid, nil, 0, sh, 0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pkt)
	f.Add(append(append([]byte(nil), pkt...), pkt...)) // coalesced
	f.Fuzz(func(t *testing.T, b []byte) {
		rem := b
		for len(rem) > 0 {
			_, payload, n, err := openInitial(rem, sk)
			if err != nil || n <= 0 {
				return
			}
			_, _ = parseFrames(payload)
			rem = rem[n:]
		}
	})
}

// The message parsers bound every length they read.
func FuzzParsers(f *testing.F) {
	f.Add(fakeServerHello(GroupX25519MLKEM768, make([]byte, 1120))[5:])
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 6, 0, 0, 3, 0x30, 0x01, 0x00})
	// A zlib CompressedCertificate whose 1 MB of zeros claims 10 bytes: the
	// inflater must stop at the declared length.
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write(make([]byte, 1<<20))
	_ = zw.Close()
	cc := []byte{0, byte(CertCompZlib), 0, 0, 10, byte(z.Len() >> 16), byte(z.Len() >> 8), byte(z.Len())}
	f.Add(append(cc, z.Bytes()...))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseServerHello(b)
		_, _ = parseCertificate(b)
		_, _ = parseExtensions(b)
		_ = parseEncryptedExtensions(b, &Outcome{})
		_, _ = parseAlert(b)
		_, _, _ = parseCompressedCertificate(b)
		_, _ = quicParseServerHello(b)
		_, _ = parseFrames(b)
		_, _, _ = parseRetry(b, b[:min(len(b), 8)], nil)
		var cs cryptoStream
		if v, n, ok := readVarint(b); ok {
			cs.add(v, b[n:])
			_, _ = cs.serverHelloReady()
		}
		if len(b) >= chachaKeySize+chachaNonceSize {
			a, _ := newChaCha20Poly1305(b[:chachaKeySize])
			_, _ = a.Open(nil, b[chachaKeySize:chachaKeySize+chachaNonceSize], b[chachaKeySize+chachaNonceSize:], nil)
		}
	})
}
