package rawtls

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func quicMustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestQUICRFC9001AppendixA1 verifies Initial key derivation against the official
// RFC 9001 Appendix A.1 test vectors for DCID 8394c8f03e515708.
func TestQUICRFC9001AppendixA1(t *testing.T) {
	dcid := quicMustHex(t, "8394c8f03e515708")

	ck, err := deriveInitialKeys(dcid, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ck.secret, quicMustHex(t, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")) {
		t.Errorf("client_initial_secret = %x", ck.secret)
	}
	if !bytes.Equal(ck.key, quicMustHex(t, "1f369613dd76d5467730efcbe3b1a22d")) {
		t.Errorf("client key = %x", ck.key)
	}
	if !bytes.Equal(ck.iv, quicMustHex(t, "fa044b2f42a3fd3b46fb255c")) {
		t.Errorf("client iv = %x", ck.iv)
	}
	if !bytes.Equal(ck.hpKey, quicMustHex(t, "9f50449e04a0e810283a1e9933adedd2")) {
		t.Errorf("client hp = %x", ck.hpKey)
	}

	sk, err := deriveInitialKeys(dcid, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk.secret, quicMustHex(t, "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")) {
		t.Errorf("server_initial_secret = %x", sk.secret)
	}
	if !bytes.Equal(sk.key, quicMustHex(t, "cf3a5331653c364c88f0f379b6067e37")) {
		t.Errorf("server key = %x", sk.key)
	}
	if !bytes.Equal(sk.iv, quicMustHex(t, "0ac1493ca1905853b0bba03e")) {
		t.Errorf("server iv = %x", sk.iv)
	}
	if !bytes.Equal(sk.hpKey, quicMustHex(t, "c206b8d9b9f0f37644430b490eeaa314")) {
		t.Errorf("server hp = %x", sk.hpKey)
	}
}

// RFC 9001 Appendix A.3: the server's Initial, protected with the server
// Initial keys of DCID 8394c8f03e515708, opens to the published frames.
func TestQUICRFC9001AppendixA3(t *testing.T) {
	sk, err := deriveInitialKeys(quicMustHex(t, "8394c8f03e515708"), true)
	if err != nil {
		t.Fatal(err)
	}
	pkt := quicMustHex(t, "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"+
		"5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"+
		"dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"+
		"022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"+
		"2158407dd074ee")
	want := quicMustHex(t, "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"+
		"88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"+
		"0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"+
		"020304")
	pn, payload, consumed, err := openInitial(pkt, sk)
	if err != nil {
		t.Fatal(err)
	}
	if pn != 1 || consumed != len(pkt) || !bytes.Equal(payload, want) {
		t.Fatalf("pn %d, consumed %d of %d, payload %x", pn, consumed, len(pkt), payload)
	}
	pf, err := parseFrames(payload)
	if err != nil || len(pf.chunks) != 1 || pf.chunks[0].data[0] != 2 {
		t.Fatalf("frames %+v %v: want one CRYPTO frame holding the ServerHello", pf, err)
	}
	sh, err := quicParseServerHello(pf.chunks[0].data)
	if err != nil || sh.group != GroupX25519 || sh.shareLen != 32 || sh.version != 0x0304 {
		t.Fatalf("ServerHello %+v %v", sh, err)
	}
}

// RFC 9001 Appendix A.4: the published Retry carries a valid integrity tag
// for ODCID 8394c8f03e515708 (and an empty client connection ID).
func TestQUICRFC9001AppendixA4Retry(t *testing.T) {
	odcid := quicMustHex(t, "8394c8f03e515708")
	retry := quicMustHex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	if tag := retryIntegrityTag(odcid, retry[:len(retry)-16]); !bytes.Equal(tag, retry[len(retry)-16:]) {
		t.Fatalf("tag %x", tag)
	}
	scid, tok, ok := parseRetry(retry, odcid, nil)
	if !ok || !bytes.Equal(scid, quicMustHex(t, "f067a5502a4262b5")) || string(tok) != "token" {
		t.Fatalf("parseRetry: %x %q %v", scid, tok, ok)
	}
	bad := append([]byte(nil), retry...)
	bad[len(bad)-1] ^= 1
	if _, _, ok := parseRetry(bad, odcid, nil); ok {
		t.Fatal("a Retry with a wrong tag was accepted")
	}
	if _, _, ok := parseRetry(retry, odcid, []byte{1}); ok {
		t.Fatal("a Retry for another connection ID was accepted")
	}
	if _, _, ok := parseRetry(retry, quicMustHex(t, "0000000000000000"), nil); ok {
		t.Fatal("a Retry authenticated for another ODCID was accepted")
	}
}

func TestQUICInitialSealOpenRoundTrip(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 10, 11, 12, 13, 14, 15, 16}
	ck, err := deriveInitialKeys(dcid, false)
	if err != nil {
		t.Fatal(err)
	}
	frame := appendCryptoFrame(nil, 0, []byte("hello quic"))
	pkt, err := sealInitial(ck, dcid, scid, nil, 7, frame, minInitialPacket)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) < minInitialPacket {
		t.Fatalf("padded Initial packet len %d < %d", len(pkt), minInitialPacket)
	}
	pn, plain, consumed, err := openInitial(pkt, ck)
	if err != nil {
		t.Fatal(err)
	}
	if pn != 7 || consumed != len(pkt) {
		t.Fatalf("pn=%d consumed=%d len=%d", pn, consumed, len(pkt))
	}
	pf, err := parseFrames(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.chunks) != 1 || string(pf.chunks[0].data) != "hello quic" {
		t.Fatalf("chunks = %+v", pf.chunks)
	}
}

func buildMockQUICServerHello(group uint16, shareLen int, hrr bool) []byte {
	var b tlsBuilder
	b.u8(2) // ServerHello
	b.vec24(func() {
		b.u16(0x0303)
		var randBytes [32]byte
		if hrr {
			randBytes = hrrRandom
		}
		b.raw(randBytes[:])
		b.u8(0)
		b.u16(SuiteAES128GCMSHA256)
		b.u8(0)
		b.vec16(func() {
			b.ext(extSupportedVersions, func() { b.u16(0x0304) })
			b.ext(extKeyShare, func() {
				b.u16(group)
				if !hrr {
					b.vec16(func() { b.raw(make([]byte, shareLen)) })
				}
			})
		})
	})
	return b.b
}

func startMockQUIC(t *testing.T, handler func(conn *net.UDPConn)) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go handler(conn)
	return conn.LocalAddr().String()
}

func extractQUICHeaderIDs(pkt []byte) (dcid, scid []byte) {
	dlen := int(pkt[5])
	dcid = append([]byte(nil), pkt[6:6+dlen]...)
	slen := int(pkt[6+dlen])
	scid = append([]byte(nil), pkt[7+dlen:7+dlen+slen]...)
	return dcid, scid
}

func TestQUICProbeHybridMultiDatagram(t *testing.T) {
	addr := startMockQUIC(t, func(conn *net.UDPConn) {
		buf := make([]byte, maxReadBuf)
		stream := &cryptoStream{}
		var dcid, scid []byte
		var ck, sk *initialKeys
		for {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			if ck == nil {
				dcid, scid = extractQUICHeaderIDs(pkt)
				ck, _ = deriveInitialKeys(dcid, false)
				sk, _ = deriveInitialKeys(dcid, true)
			}
			_, plain, _, err := openInitial(pkt, ck)
			if err != nil {
				return
			}
			pf, err := parseFrames(plain)
			if err != nil {
				return
			}
			for _, c := range pf.chunks {
				stream.add(c.offset, c.data)
			}
			// Wait until full ClientHello arrives (ML-KEM spans 2 datagrams).
			if stream.cont < 4 {
				continue
			}
			chLen := int(stream.buf[1])<<16 | int(stream.buf[2])<<8 | int(stream.buf[3])
			if stream.cont < 4+chLen {
				continue
			}
			sh := buildMockQUICServerHello(GroupX25519MLKEM768, 1120, false)
			// Split ServerHello across two server Initial packets to test reassembly.
			mid := len(sh) / 2
			p1, _ := sealInitial(sk, scid, dcid, nil, 0, appendCryptoFrame(nil, 0, sh[:mid]), 0)
			p2, _ := sealInitial(sk, scid, dcid, nil, 1, appendCryptoFrame(nil, uint64(mid), sh[mid:]), 0)
			_, _ = conn.WriteToUDP(append(p1, p2...), raddr)
			return
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := ProbeQUIC(ctx, addr, "localhost",
		[]uint16{GroupX25519MLKEM768, GroupX25519},
		[]uint16{GroupX25519MLKEM768, GroupX25519})
	if err != nil {
		t.Fatalf("ProbeQUIC: %v", err)
	}
	if !out.Answered || out.Version != 0x0304 || out.Group != GroupX25519MLKEM768 || out.ShareLen != 1120 {
		t.Fatalf("unexpected outcome: %+v", out)
	}
}

func TestQUICProbeRetryAndAlert(t *testing.T) {
	t.Run("retry then X25519", func(t *testing.T) {
		newSCID := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
		addr := startMockQUIC(t, func(conn *net.UDPConn) {
			buf := make([]byte, maxReadBuf)
			sentRetry := false
			for {
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, raddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				dcid, scid := extractQUICHeaderIDs(pkt)
				if !sentRetry {
					sentRetry = true
					var retry []byte
					retry = append(retry, 0xf0)
					retry = binary.BigEndian.AppendUint32(retry, quicVersion1)
					retry = append(retry, byte(len(scid)))
					retry = append(retry, scid...)
					retry = append(retry, byte(len(newSCID)))
					retry = append(retry, newSCID...)
					retry = append(retry, []byte("tok123")...)
					// A Retry with a bad tag first: the client must ignore it.
					forged := append(append([]byte(nil), retry...), make([]byte, 16)...)
					_, _ = conn.WriteToUDP(forged, raddr)
					retry = append(retry, retryIntegrityTag(dcid, retry)...)
					_, _ = conn.WriteToUDP(retry, raddr)
					_, _ = conn.WriteToUDP(retry, raddr) // a duplicate is ignored too
					continue
				}
				if !bytes.Equal(dcid, newSCID) {
					continue
				}
				sk, _ := deriveInitialKeys(newSCID, true)
				sh := buildMockQUICServerHello(GroupX25519, 32, false)
				resp, _ := sealInitial(sk, scid, newSCID, nil, 0, appendCryptoFrame(nil, 0, sh), 0)
				_, _ = conn.WriteToUDP(resp, raddr)
				return
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := ProbeQUIC(ctx, addr, "localhost", []uint16{GroupX25519}, []uint16{GroupX25519})
		if err != nil {
			t.Fatalf("ProbeQUIC: %v", err)
		}
		if !out.Retried || out.Group != GroupX25519 || out.ShareLen != 32 {
			t.Fatalf("unexpected outcome: %+v", out)
		}
	})

	t.Run("connection close with TLS alert", func(t *testing.T) {
		addr := startMockQUIC(t, func(conn *net.UDPConn) {
			buf := make([]byte, maxReadBuf)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dcid, scid := extractQUICHeaderIDs(buf[:n])
			sk, _ := deriveInitialKeys(dcid, true)
			var closeFrame []byte
			closeFrame = append(closeFrame, 0x1c)
			closeFrame = appendVarint(closeFrame, 0x0128)
			closeFrame = appendVarint(closeFrame, 0)
			closeFrame = appendVarint(closeFrame, uint64(len("no group")))
			closeFrame = append(closeFrame, "no group"...)
			resp, _ := sealInitial(sk, scid, dcid, nil, 0, closeFrame, 0)
			_, _ = conn.WriteToUDP(resp, raddr)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := ProbeQUIC(ctx, addr, "localhost", []uint16{GroupX25519}, []uint16{GroupX25519})
		if err != nil {
			t.Fatalf("ProbeQUIC: %v", err)
		}
		if !out.HasAlert || out.Alert != 40 || out.CloseReason != "no group" {
			t.Fatalf("unexpected outcome: %+v", out)
		}
	})
}
