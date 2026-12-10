package rawtls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const extQUICTransport uint16 = 0x0039

// QUIC variable-length integer encoding (RFC 9000 section 16).
func varintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	default:
		return 8
	}
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(0x40|(v>>8)), byte(v))
	case v < 1<<30:
		return append(b, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b,
			byte(0xc0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func readVarint(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n = 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

func appendTransportParam(b []byte, id uint64, val []byte) []byte {
	b = appendVarint(b, id)
	b = appendVarint(b, uint64(len(val)))
	return append(b, val...)
}

func appendTransportParamVarint(b []byte, id, val uint64) []byte {
	return appendTransportParam(b, id, appendVarint(nil, val))
}

// buildTransportParams encodes minimal RFC 9000 section 18.2 client transport
// parameters, including initial_source_connection_id (0x0f).
func buildTransportParams(scid []byte) []byte {
	var b []byte
	b = appendTransportParamVarint(b, 0x01, 30000)   // max_idle_timeout (30s)
	b = appendTransportParamVarint(b, 0x04, 1048576) // initial_max_data
	b = appendTransportParamVarint(b, 0x05, 262144)  // initial_max_stream_data_bidi_local
	b = appendTransportParamVarint(b, 0x06, 262144)  // initial_max_stream_data_bidi_remote
	b = appendTransportParamVarint(b, 0x07, 262144)  // initial_max_stream_data_uni
	b = appendTransportParamVarint(b, 0x08, 100)     // initial_max_streams_bidi
	b = appendTransportParamVarint(b, 0x09, 100)     // initial_max_streams_uni
	b = appendTransportParam(b, 0x0f, scid)          // initial_source_connection_id
	return b
}

type tlsBuilder struct{ b []byte }

func (b *tlsBuilder) u8(v uint8)   { b.b = append(b.b, v) }
func (b *tlsBuilder) u16(v uint16) { b.b = binary.BigEndian.AppendUint16(b.b, v) }
func (b *tlsBuilder) raw(p []byte) { b.b = append(b.b, p...) }

func (b *tlsBuilder) vec8(f func()) {
	i := len(b.b)
	b.u8(0)
	f()
	b.b[i] = byte(len(b.b) - i - 1)
}

func (b *tlsBuilder) vec16(f func()) {
	i := len(b.b)
	b.u16(0)
	f()
	n := len(b.b) - i - 2
	b.b[i], b.b[i+1] = byte(n>>8), byte(n)
}

func (b *tlsBuilder) vec24(f func()) {
	i := len(b.b)
	b.b = append(b.b, 0, 0, 0)
	f()
	n := len(b.b) - i - 3
	b.b[i], b.b[i+1], b.b[i+2] = byte(n>>16), byte(n>>8), byte(n)
}

func (b *tlsBuilder) ext(typ uint16, f func()) {
	b.u16(typ)
	b.vec16(f)
}

type shareEntry struct {
	group uint16
	pub   []byte
}

func quicGenShare(g uint16) (shareEntry, error) {
	switch g {
	case GroupX25519:
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return shareEntry{}, err
		}
		return shareEntry{group: g, pub: priv.PublicKey().Bytes()}, nil
	case GroupX25519MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return shareEntry{}, err
		}
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return shareEntry{}, err
		}
		pub := append([]byte(nil), dk.EncapsulationKey().Bytes()...)
		pub = append(pub, priv.PublicKey().Bytes()...)
		return shareEntry{group: g, pub: pub}, nil
	default:
		return shareEntry{}, fmt.Errorf("unsupported QUIC probe group 0x%04x", g)
	}
}

// quicBuildClientHello constructs a TLS 1.3 ClientHello suitable for QUIC v1 / h3:
// empty legacy_session_id (RFC 9001 section 8.4), ALPN "h3", and
// quic_transport_parameters (0x0039).
func quicBuildClientHello(sni string, groups, shares []uint16, scid []byte) ([]byte, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	entries := make([]shareEntry, 0, len(shares))
	for _, g := range shares {
		se, err := quicGenShare(g)
		if err != nil {
			return nil, err
		}
		entries = append(entries, se)
	}
	tp := buildTransportParams(scid)

	var b tlsBuilder
	b.u8(1) // ClientHello
	b.vec24(func() {
		b.u16(0x0303)
		b.raw(random[:])
		b.u8(0) // empty legacy_session_id (required by RFC 9001)
		b.vec16(func() {
			b.u16(SuiteAES128GCMSHA256)
			b.u16(SuiteAES256GCMSHA384)
			b.u16(SuiteChaCha20Poly1305SHA256)
		})
		b.vec8(func() { b.u8(0) }) // legacy_compression_methods
		b.vec16(func() {
			if sni != "" {
				b.ext(extServerName, func() {
					b.vec16(func() {
						b.u8(0)
						b.vec16(func() { b.raw([]byte(sni)) })
					})
				})
			}
			b.ext(extSupportedGroups, func() {
				b.vec16(func() {
					for _, g := range groups {
						b.u16(g)
					}
				})
			})
			b.ext(extSigAlgs, func() {
				b.vec16(func() {
					for _, s := range DefaultSigAlgs {
						b.u16(s)
					}
				})
			})
			b.ext(extALPN, func() {
				b.vec16(func() {
					b.vec8(func() { b.raw([]byte("h3")) })
				})
			})
			b.ext(extSupportedVersions, func() {
				b.vec8(func() { b.u16(0x0304) })
			})
			b.ext(extPSKModes, func() {
				b.vec8(func() { b.u8(1) })
			})
			b.ext(extKeyShare, func() {
				b.vec16(func() {
					for _, e := range entries {
						b.u16(e.group)
						b.vec16(func() { b.raw(e.pub) })
					}
				})
			})
			b.ext(extQUICTransport, func() {
				b.raw(tp)
			})
		})
	})
	return b.b, nil
}

type cryptoChunk struct {
	offset uint64
	data   []byte
}

type parsedFrames struct {
	chunks      []cryptoChunk
	hasClose    bool
	closeCode   uint64
	closeReason string
}

// parseFrames extracts CRYPTO and CONNECTION_CLOSE frames from a decrypted
// QUIC Initial packet payload, skipping PADDING, PING and ACK frames.
func parseFrames(payload []byte) (parsedFrames, error) {
	var out parsedFrames
	pos := 0
	for pos < len(payload) {
		ft, n, ok := readVarint(payload[pos:])
		if !ok {
			return out, errors.New("truncated QUIC frame type")
		}
		pos += n
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK, ACK_ECN
			// largest_ack, ack_delay, ack_range_count, first_ack_range
			var rangeCount uint64
			for i := 0; i < 4; i++ {
				v, vn, ok := readVarint(payload[pos:])
				if !ok {
					return out, errors.New("truncated ACK frame")
				}
				if i == 2 {
					rangeCount = v
				}
				pos += vn
			}
			for i := uint64(0); i < rangeCount; i++ {
				for j := 0; j < 2; j++ {
					_, vn, ok := readVarint(payload[pos:])
					if !ok {
						return out, errors.New("truncated ACK range")
					}
					pos += vn
				}
			}
			if ft == 0x03 {
				for i := 0; i < 3; i++ {
					_, vn, ok := readVarint(payload[pos:])
					if !ok {
						return out, errors.New("truncated ACK ECN counts")
					}
					pos += vn
				}
			}
		case 0x06: // CRYPTO
			off, vn, ok := readVarint(payload[pos:])
			if !ok {
				return out, errors.New("truncated CRYPTO offset")
			}
			pos += vn
			ln, vn, ok := readVarint(payload[pos:])
			if !ok || ln > uint64(len(payload)-pos-vn) {
				return out, errors.New("truncated CRYPTO length")
			}
			pos += vn
			data := make([]byte, ln)
			copy(data, payload[pos:pos+int(ln)])
			pos += int(ln)
			out.chunks = append(out.chunks, cryptoChunk{offset: off, data: data})
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			code, vn, ok := readVarint(payload[pos:])
			if !ok {
				return out, errors.New("truncated CONNECTION_CLOSE code")
			}
			pos += vn
			if ft == 0x1c {
				_, vn, ok = readVarint(payload[pos:]) // offending frame type
				if !ok {
					return out, errors.New("truncated CONNECTION_CLOSE frame type")
				}
				pos += vn
			}
			rlen, vn, ok := readVarint(payload[pos:])
			if !ok || rlen > uint64(len(payload)-pos-vn) {
				return out, errors.New("truncated CONNECTION_CLOSE reason")
			}
			pos += vn
			out.hasClose = true
			out.closeCode = code
			out.closeReason = string(payload[pos : pos+int(rlen)])
			pos += int(rlen)
		default:
			// Unknown frame type in Initial; stop parsing this packet.
			return out, nil
		}
	}
	return out, nil
}

// isVersionNegotiation reports whether pkt is a QUIC Version Negotiation packet
// (Long Header with Version == 0).
func isVersionNegotiation(pkt []byte) bool {
	return len(pkt) >= 7 && pkt[0]&0x80 != 0 && binary.BigEndian.Uint32(pkt[1:5]) == 0
}

// parseRetry recognizes a QUIC v1 Retry packet answering the Initial sent with
// odcid as destination and ourSCID as source, and returns the connection ID to
// use from now on and the token to echo. A Retry that fails any check of RFC
// 9000 section 17.2.5.2 or the integrity tag of RFC 9001 section 5.8 is not a
// Retry from that server: ok is false and the caller discards it.
func parseRetry(pkt, odcid, ourSCID []byte) (newDCID, token []byte, ok bool) {
	if len(pkt) < 7+retryTagLen || pkt[0]&0x80 == 0 {
		return nil, nil, false
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != quicVersion1 {
		return nil, nil, false
	}
	if (pkt[0]>>4)&0x03 != 3 { // Retry type == 3
		return nil, nil, false
	}
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if pos+dcidLen >= len(pkt) {
		return nil, nil, false
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen
	scidLen := int(pkt[pos])
	pos++
	if pos+scidLen+retryTagLen > len(pkt) {
		return nil, nil, false
	}
	scid := pkt[pos : pos+scidLen]
	pos += scidLen
	tokEnd := len(pkt) - retryTagLen
	tok := pkt[pos:tokEnd]
	switch {
	case !bytes.Equal(dcid, ourSCID): // not for this connection
		return nil, nil, false
	case bytes.Equal(scid, odcid): // must change the connection ID
		return nil, nil, false
	case len(tok) == 0: // a Retry without a token is invalid
		return nil, nil, false
	case !hmac.Equal(retryIntegrityTag(odcid, pkt[:tokEnd]), pkt[tokEnd:]):
		return nil, nil, false
	}
	return append([]byte(nil), scid...), append([]byte(nil), tok...), true
}

// QUIC v1 Retry integrity (RFC 9001 section 5.8): AES-128-GCM with a fixed key
// and nonce, empty plaintext, and the original destination connection ID
// followed by the Retry packet (without its tag) as associated data.
const retryTagLen = 16

var (
	retryKey   = []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
	retryNonce = []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
)

func retryIntegrityTag(odcid, retryNoTag []byte) []byte {
	block, err := aes.NewCipher(retryKey)
	if err != nil {
		panic(err) // a fixed 16-byte key
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	pseudo := make([]byte, 0, 1+len(odcid)+len(retryNoTag))
	pseudo = append(pseudo, byte(len(odcid)))
	pseudo = append(pseudo, odcid...)
	pseudo = append(pseudo, retryNoTag...)
	return gcm.Seal(nil, retryNonce, nil, pseudo)
}

// appendCryptoFrame encodes one QUIC CRYPTO frame (type 0x06).
func appendCryptoFrame(b []byte, offset uint64, data []byte) []byte {
	b = append(b, 0x06)
	b = appendVarint(b, offset)
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

type serverHelloInfo struct {
	version  uint16
	group    uint16
	shareLen int
	isHRR    bool
}

// quicParseServerHello parses a complete TLS handshake message (4-byte header +
// ServerHello body) from reassembled CRYPTO bytes.
func quicParseServerHello(msg []byte) (*serverHelloInfo, error) {
	if len(msg) < 4 {
		return nil, errors.New("truncated TLS handshake header")
	}
	if msg[0] != 2 {
		return nil, fmt.Errorf("expected ServerHello (2), got handshake type %d", msg[0])
	}
	bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if len(msg) < 4+bodyLen {
		return nil, errors.New("incomplete ServerHello")
	}
	b := msg[4 : 4+bodyLen]
	if len(b) < 2+32+1 {
		return nil, errors.New("truncated ServerHello")
	}
	info := &serverHelloInfo{}
	var random [32]byte
	copy(random[:], b[2:34])
	info.isHRR = random == hrrRandom
	pos := 34
	sidLen := int(b[pos])
	pos++
	if pos+sidLen+3 > len(b) {
		return nil, errors.New("truncated ServerHello session ID")
	}
	pos += sidLen + 2 + 1 // skip session_id, cipher_suite, compression
	if pos == len(b) {
		return info, nil
	}
	if pos+2 > len(b) {
		return nil, errors.New("truncated ServerHello extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+extLen > len(b) {
		return nil, errors.New("truncated ServerHello extensions")
	}
	extEnd := pos + extLen
	for pos+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		ln := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+ln > extEnd {
			return nil, errors.New("truncated ServerHello extension body")
		}
		data := b[pos : pos+ln]
		pos += ln
		switch typ {
		case extSupportedVersions:
			if len(data) == 2 {
				info.version = binary.BigEndian.Uint16(data)
			}
		case extKeyShare:
			if len(data) >= 2 {
				info.group = binary.BigEndian.Uint16(data[:2])
				if !info.isHRR && len(data) >= 4 {
					info.shareLen = int(binary.BigEndian.Uint16(data[2:4]))
				}
			}
		}
	}
	return info, nil
}
