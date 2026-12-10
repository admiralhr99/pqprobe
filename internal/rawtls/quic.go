package rawtls

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"time"
)

const (
	maxCryptoChunk = 1000
	maxReadBuf     = 65535
)

// QUICOutcome describes what a QUIC v1 Initial probe observed from the server.
type QUICOutcome struct {
	Answered    bool
	Version     uint16 // TLS selected_version from ServerHello (0x0304 for TLS 1.3)
	Group       uint16 // ServerHello key_share group
	ShareLen    int    // ServerHello key_share length
	HRR         bool   // server answered with a HelloRetryRequest
	HRRGroup    uint16 // group requested by HelloRetryRequest
	HasAlert    bool   // server sent CONNECTION_CLOSE with a CRYPTO_ERROR (0x0100..0x01ff)
	Alert       byte   // TLS alert description byte
	HasClose    bool
	CloseCode   uint64
	CloseReason string
	Retried     bool // server sent a QUIC Retry packet
	VersionNeg  bool // server sent a QUIC Version Negotiation packet
}

// cryptoStream reassembles potentially out-of-order CRYPTO frames starting at
// offset 0 into a contiguous prefix.
type cryptoStream struct {
	buf  []byte
	have []bool
	cont int // length of contiguous prefix from offset 0
}

func (s *cryptoStream) add(offset uint64, data []byte) {
	if len(data) == 0 || offset > 65536 || offset+uint64(len(data)) > 65536 {
		return
	}
	end := int(offset) + len(data)
	if end > len(s.buf) {
		nb := make([]byte, end)
		copy(nb, s.buf)
		s.buf = nb
		nh := make([]bool, end)
		copy(nh, s.have)
		s.have = nh
	}
	copy(s.buf[offset:end], data)
	for i := int(offset); i < end; i++ {
		s.have[i] = true
	}
	for s.cont < len(s.have) && s.have[s.cont] {
		s.cont++
	}
}

func (s *cryptoStream) serverHelloReady() ([]byte, bool) {
	if s.cont < 4 {
		return nil, false
	}
	bodyLen := int(s.buf[1])<<16 | int(s.buf[2])<<8 | int(s.buf[3])
	if bodyLen > 16384 {
		return s.buf[:s.cont], true
	}
	if s.cont < 4+bodyLen {
		return nil, false
	}
	return s.buf[:4+bodyLen], true
}

func sendClientHello(conn net.Conn, keys *initialKeys, dcid, scid, token, ch []byte, startPN uint32) (uint32, error) {
	pn := startPN
	for off := 0; off < len(ch); off += maxCryptoChunk {
		end := off + maxCryptoChunk
		if end > len(ch) {
			end = len(ch)
		}
		frame := appendCryptoFrame(nil, uint64(off), ch[off:end])
		pkt, err := sealInitial(keys, dcid, scid, token, pn, frame, minInitialPacket)
		if err != nil {
			return pn, err
		}
		if _, err := conn.Write(pkt); err != nil {
			return pn, err
		}
		pn++
	}
	return pn, nil
}

// ProbeQUIC sends a QUIC v1 Initial ClientHello (ALPN "h3") offering groups
// and key shares to addr over UDP, and parses the server's Initial reply
// (ServerHello, HelloRetryRequest, Retry, Version Negotiation or
// CONNECTION_CLOSE). It stops once the ServerHello is parsed; no full QUIC
// handshake or HTTP/3 request is sent.
func ProbeQUIC(ctx context.Context, addr, sni string, groups, shares []uint16) (*QUICOutcome, error) {
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(4 * time.Second)
	}

	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	if _, err := rand.Read(dcid); err != nil {
		return nil, err
	}
	if _, err := rand.Read(scid); err != nil {
		return nil, err
	}

	ch, err := quicBuildClientHello(sni, groups, shares, scid)
	if err != nil {
		return nil, err
	}

	odcid := dcid // a Retry is authenticated against the first destination ID
	cKeys, err := deriveInitialKeys(dcid, false)
	if err != nil {
		return nil, err
	}
	sKeys, err := deriveInitialKeys(dcid, true)
	if err != nil {
		return nil, err
	}

	var token []byte
	pn, err := sendClientHello(conn, cKeys, dcid, scid, token, ch, 0)
	if err != nil {
		return nil, err
	}

	out := &QUICOutcome{}
	stream := &cryptoStream{}
	buf := make([]byte, maxReadBuf)
	retried := false
	retransmitted := false
	gotInitial := false

	retransmitWait := time.Until(deadline) / 2
	if retransmitWait > 750*time.Millisecond {
		retransmitWait = 750 * time.Millisecond
	}
	if retransmitWait < 150*time.Millisecond {
		retransmitWait = 150 * time.Millisecond
	}

	for {
		now := time.Now()
		if !now.Before(deadline) {
			return out, context.DeadlineExceeded
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		readUntil := deadline
		if !retransmitted && !gotInitial {
			if t := now.Add(retransmitWait); t.Before(readUntil) {
				readUntil = t
			}
		}
		_ = conn.SetReadDeadline(readUntil)
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && !retransmitted && !gotInitial && time.Now().Before(deadline) {
				retransmitted = true
				pn, err = sendClientHello(conn, cKeys, dcid, scid, token, ch, pn)
				if err != nil {
					return out, err
				}
				continue
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return out, ctxErr // the AfterFunc closed the socket: report why
			}
			return out, err
		}

		datagram := buf[:n]
		if isVersionNegotiation(datagram) {
			out.Answered = true
			out.VersionNeg = true
			return out, nil
		}
		if newDCID, retryTok, ok := parseRetry(datagram, odcid, scid); ok {
			if retried {
				// RFC 9000 section 17.2.5.2: only the first Retry counts. A second
				// one is often a copy, answering the retransmitted Initial.
				continue
			}
			out.Answered = true
			out.Retried = true
			retried = true
			retransmitted = false // allow one retransmission of the post-Retry Initial
			dcid = newDCID
			token = retryTok
			cKeys, err = deriveInitialKeys(dcid, false)
			if err != nil {
				return out, err
			}
			sKeys, err = deriveInitialKeys(dcid, true)
			if err != nil {
				return out, err
			}
			stream = &cryptoStream{}
			pn, err = sendClientHello(conn, cKeys, dcid, scid, token, ch, pn)
			if err != nil {
				return out, err
			}
			continue
		}

		// Process any coalesced Initial packets in this datagram.
		rem := datagram
		for len(rem) > 0 {
			_, payload, consumed, err := openInitial(rem, sKeys)
			if err != nil {
				break
			}
			rem = rem[consumed:]
			out.Answered = true
			gotInitial = true
			pf, err := parseFrames(payload)
			if err != nil {
				return out, err
			}
			for _, c := range pf.chunks {
				stream.add(c.offset, c.data)
			}
			if pf.hasClose {
				out.HasClose = true
				out.CloseCode = pf.closeCode
				out.CloseReason = pf.closeReason
				if pf.closeCode >= 0x0100 && pf.closeCode <= 0x01ff {
					out.HasAlert = true
					out.Alert = byte(pf.closeCode & 0xff)
				}
				return out, nil
			}
			if msg, ready := stream.serverHelloReady(); ready {
				sh, err := quicParseServerHello(msg)
				if err != nil {
					return out, err
				}
				out.Version = sh.version
				if sh.isHRR {
					out.HRR = true
					out.HRRGroup = sh.group
				} else {
					out.Group = sh.group
					out.ShareLen = sh.shareLen
				}
				return out, nil
			}
		}
	}
}
