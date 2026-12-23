package rawtls

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Record and handshake types, extension ids.
const (
	recCCS       byte = 20
	recAlert     byte = 21
	recHandshake byte = 22
	recAppData   byte = 23

	hsClientHello         byte = 1
	hsServerHello         byte = 2
	hsEncryptedExtensions byte = 8
	hsCertificate         byte = 11
	hsCertificateRequest  byte = 13
	hsCertificateVerify   byte = 15
	hsFinished            byte = 20
	hsCompressedCert      byte = 25
	hsMessageHash         byte = 254

	extServerName        uint16 = 0
	extSupportedGroups   uint16 = 10
	extECPointFormats    uint16 = 11
	extSigAlgs           uint16 = 13
	extALPN              uint16 = 16
	extPadding           uint16 = 21
	extExtendedMS        uint16 = 23
	extCompressCert      uint16 = 27
	extSupportedVersions uint16 = 43
	extCookie            uint16 = 44
	extPSKModes          uint16 = 45
	extKeyShare          uint16 = 51
	extRenegotiation     uint16 = 0xff01
)

// hrrRandom is the fixed ServerHello.random that marks a HelloRetryRequest.
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// Errors for replies that are not a TLS conversation.
var (
	ErrNotTLS = errors.New("reply is not a TLS record")
	ErrClosed = errors.New("connection closed before a TLS reply")
)

// violation is a protocol error committed by the server.
type violation string

func (v violation) Error() string { return string(v) }

type builder struct{ b []byte }

func (b *builder) u8(v uint8)   { b.b = append(b.b, v) }
func (b *builder) u16(v uint16) { b.b = binary.BigEndian.AppendUint16(b.b, v) }
func (b *builder) raw(p []byte) { b.b = append(b.b, p...) }

func (b *builder) vec8(f func()) {
	i := len(b.b)
	b.u8(0)
	f()
	b.b[i] = byte(len(b.b) - i - 1)
}

func (b *builder) vec16(f func()) {
	i := len(b.b)
	b.u16(0)
	f()
	n := len(b.b) - i - 2
	b.b[i], b.b[i+1] = byte(n>>8), byte(n)
}

func (b *builder) vec24(f func()) {
	i := len(b.b)
	b.b = append(b.b, 0, 0, 0)
	f()
	n := len(b.b) - i - 3
	b.b[i], b.b[i+1], b.b[i+2] = byte(n>>16), byte(n>>8), byte(n)
}

func (b *builder) ext(typ uint16, f func()) {
	b.u16(typ)
	b.vec16(f)
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}

func (r *reader) u8() uint8 {
	if p := r.take(1); p != nil {
		return p[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if p := r.take(2); p != nil {
		return binary.BigEndian.Uint16(p)
	}
	return 0
}

func (r *reader) u24() int {
	if p := r.take(3); p != nil {
		return int(p[0])<<16 | int(p[1])<<8 | int(p[2])
	}
	return 0
}

func (r *reader) vec8() []byte  { return r.take(int(r.u8())) }
func (r *reader) vec16() []byte { return r.take(int(r.u16())) }
func (r *reader) vec24() []byte { return r.take(r.u24()) }
func (r *reader) empty() bool   { return len(r.b) == 0 }

// Hello describes a TLS 1.3 ClientHello.
type Hello struct {
	ServerName string
	Suites     []uint16 // default: AES-GCM and ChaCha20-Poly1305 TLS 1.3 suites
	Groups     []uint16 // supported_groups, in client preference order
	// Shares lists the groups to send a key_share for, in this order. An empty
	// list sends an empty key_share extension, which forces a HelloRetryRequest.
	Shares  []uint16
	SigAlgs []uint16 // default: DefaultSigAlgs
	ALPN    []string
	// Versions lists supported_versions. The default is TLS 1.3 only, so a
	// TLS 1.2 server answers with a protocol_version alert instead of
	// silently falling back, which keeps key-exchange probes isolated.
	Versions []uint16
	// PadTo pads the ClientHello message to at least this many bytes with the
	// RFC 7685 padding extension. Keep it below 16000 so it fits one record.
	PadTo int
	// MaxRecordBytes, when > 0, splits the ClientHello handshake message across
	// multiple TLS handshake records of at most this many bytes (RFC 8446 §5.1).
	MaxRecordBytes int
	// CompressCertAlgs advertises RFC 8879 certificate compression algorithms.
	CompressCertAlgs []uint16
	// InvalidEncapsulationKey sets the first coefficient of the ML-KEM
	// encapsulation key in every share that has one to 4095, which is not
	// below q, so the key fails the check of FIPS 203 section 7.2 that RFC
	// 10024 requires servers to run. Such shares are probe-only.
	InvalidEncapsulationKey bool
}

func (h *Hello) withDefaults() {
	if len(h.Suites) == 0 {
		h.Suites = []uint16{SuiteAES128GCMSHA256, SuiteAES256GCMSHA384, SuiteChaCha20Poly1305SHA256}
		if slices.Contains(h.Versions, VersionTLS12) {
			// ECDHE GCM/ChaCha20 suites, so a TLS 1.2 server has something to pick.
			h.Suites = append(h.Suites, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca8, 0xcca9)
		}
	}
	if len(h.SigAlgs) == 0 {
		h.SigAlgs = DefaultSigAlgs
	}
	if len(h.Versions) == 0 {
		h.Versions = []uint16{versionTLS13}
	}
}

func buildClientHello(h *Hello, random [32]byte, sid []byte, shares []*keyShare, cookie []byte) []byte {
	build := func(pad int) []byte {
		var b builder
		b.u8(hsClientHello)
		b.vec24(func() {
			b.u16(0x0303)
			b.raw(random[:])
			b.vec8(func() { b.raw(sid) })
			b.vec16(func() {
				for _, s := range h.Suites {
					b.u16(s)
				}
			})
			b.vec8(func() { b.u8(0) })
			b.vec16(func() {
				if h.ServerName != "" {
					b.ext(extServerName, func() {
						b.vec16(func() {
							b.u8(0)
							b.vec16(func() { b.raw([]byte(h.ServerName)) })
						})
					})
				}
				b.ext(extSupportedGroups, func() {
					b.vec16(func() {
						for _, g := range h.Groups {
							b.u16(g)
						}
					})
				})
				b.ext(extSigAlgs, func() {
					b.vec16(func() {
						for _, s := range h.SigAlgs {
							b.u16(s)
						}
					})
				})
				b.ext(extSupportedVersions, func() {
					b.vec8(func() {
						for _, v := range h.Versions {
							b.u16(v)
						}
					})
				})
				b.ext(extPSKModes, func() { b.vec8(func() { b.u8(1) }) })
				b.ext(extKeyShare, func() {
					b.vec16(func() {
						for _, s := range shares {
							b.u16(s.group)
							b.vec16(func() { b.raw(s.public) })
						}
					})
				})
				if len(h.ALPN) > 0 {
					b.ext(extALPN, func() {
						b.vec16(func() {
							for _, p := range h.ALPN {
								b.vec8(func() { b.raw([]byte(p)) })
							}
						})
					})
				}
				if len(h.CompressCertAlgs) > 0 {
					b.ext(extCompressCert, func() {
						b.vec8(func() {
							for _, a := range h.CompressCertAlgs {
								b.u16(a)
							}
						})
					})
				}
				if len(cookie) > 0 {
					b.ext(extCookie, func() { b.vec16(func() { b.raw(cookie) }) })
				}
				if pad >= 0 {
					b.ext(extPadding, func() { b.raw(make([]byte, pad)) })
				}
			})
		})
		return b.b
	}
	raw := build(-1)
	if h.PadTo > len(raw) {
		n := h.PadTo - len(raw) - 4
		if n < 0 {
			n = 0
		}
		raw = build(n)
	}
	return raw
}

func tlsRecord(typ byte, ver uint16, body []byte) []byte {
	out := make([]byte, 0, 5+len(body))
	out = append(out, typ, byte(ver>>8), byte(ver), byte(len(body)>>8), byte(len(body)))
	return append(out, body...)
}

// readRecord reads one record. A reply that does not start like a TLS record
// yields ErrNotTLS; EOF yields ErrClosed.
func readRecord(br *bufio.Reader) (typ byte, hdr, body []byte, err error) {
	hdr = make([]byte, 5)
	if _, err = io.ReadFull(br, hdr); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = fmt.Errorf("%w (%v)", ErrClosed, err)
		}
		return 0, nil, nil, err
	}
	typ = hdr[0]
	if typ < 20 || typ > 24 || hdr[1] != 3 {
		return 0, nil, nil, fmt.Errorf("%w: first bytes % x", ErrNotTLS, hdr)
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n > 16384+2048 {
		return 0, nil, nil, violation(fmt.Sprintf("record length %d exceeds the TLS maximum", n))
	}
	body = make([]byte, n)
	if _, err = io.ReadFull(br, body); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = fmt.Errorf("%w (%v)", ErrClosed, err)
		}
		return 0, nil, nil, err
	}
	return typ, hdr, body, nil
}

type serverHello struct {
	version     uint16
	random      [32]byte
	sessionID   []byte
	suite       uint16
	compression uint8
	isHRR       bool
	selVersion  uint16 // supported_versions; 0 when absent (TLS 1.2 and below)
	group       uint16 // key_share: the chosen group (HRR) or the server's group (ServerHello)
	share       []byte
	hasShare    bool
	cookie      []byte
}

func parseExtensions(b []byte) (map[uint16][]byte, error) {
	exts := map[uint16][]byte{}
	r := &reader{b: b}
	for !r.empty() {
		typ := r.u16()
		data := r.vec16()
		if r.bad {
			return nil, errors.New("truncated extension")
		}
		if _, dup := exts[typ]; dup {
			return nil, fmt.Errorf("duplicate extension %d", typ)
		}
		exts[typ] = data
	}
	return exts, nil
}

// parseServerHello parses a ServerHello or HelloRetryRequest body (without the
// 4-byte handshake header).
func parseServerHello(body []byte) (*serverHello, error) {
	r := &reader{b: body}
	sh := &serverHello{}
	sh.version = r.u16()
	copy(sh.random[:], r.take(32))
	sh.sessionID = r.vec8()
	sh.suite = r.u16()
	sh.compression = r.u8()
	if r.bad {
		return nil, errors.New("truncated ServerHello")
	}
	sh.isHRR = sh.random == hrrRandom
	if r.empty() {
		return sh, nil
	}
	extData := r.vec16()
	if r.bad {
		return nil, errors.New("truncated ServerHello extensions")
	}
	exts, err := parseExtensions(extData)
	if err != nil {
		return nil, fmt.Errorf("ServerHello: %w", err)
	}
	if v, ok := exts[extSupportedVersions]; ok {
		if len(v) != 2 {
			return nil, errors.New("malformed supported_versions in ServerHello")
		}
		sh.selVersion = binary.BigEndian.Uint16(v)
	}
	if ks, ok := exts[extKeyShare]; ok {
		kr := &reader{b: ks}
		sh.group = kr.u16()
		if !sh.isHRR {
			sh.share = kr.vec16()
			sh.hasShare = true
		}
		if kr.bad || !kr.empty() {
			return nil, errors.New("malformed key_share in ServerHello")
		}
	}
	if c, ok := exts[extCookie]; ok {
		cr := &reader{b: c}
		sh.cookie = cr.vec16()
		if cr.bad {
			return nil, errors.New("malformed cookie in HelloRetryRequest")
		}
	}
	return sh, nil
}

func parseAlert(b []byte) (*Alert, error) {
	if len(b) != 2 {
		return nil, fmt.Errorf("alert record has %d bytes, want 2", len(b))
	}
	return &Alert{Level: b[0], Desc: b[1]}, nil
}

func parseCertificate(body []byte) ([][]byte, error) {
	r := &reader{b: body}
	r.vec8() // certificate_request_context
	list := &reader{b: r.vec24()}
	var chain [][]byte
	for !list.empty() && !list.bad {
		der := list.vec24()
		list.vec16() // per-entry extensions (OCSP, SCT)
		if list.bad {
			break
		}
		chain = append(chain, append([]byte(nil), der...))
	}
	if r.bad || list.bad {
		return nil, errors.New("malformed Certificate message")
	}
	return chain, nil
}

// parseCompressedCertificate parses an RFC 8879 CompressedCertificate body.
// When the algorithm is zlib it also decompresses and parses the certificate
// chain; for brotli/zstd it returns the algorithm with a nil chain so the
// probe still records support without adding external compression dependencies.
func parseCompressedCertificate(body []byte) (alg uint16, chain [][]byte, err error) {
	r := &reader{b: body}
	alg = r.u16()
	uncompLen := r.u24()
	comp := r.vec24()
	if r.bad || !r.empty() || uncompLen == 0 || uncompLen > maxHandshakeMsg {
		return 0, nil, errors.New("malformed CompressedCertificate message")
	}
	if alg != CertCompZlib {
		return alg, nil, nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(comp))
	if err != nil {
		return alg, nil, fmt.Errorf("zlib CompressedCertificate: %w", err)
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(zr, int64(uncompLen)+1))
	if err != nil {
		return alg, nil, fmt.Errorf("zlib CompressedCertificate: %w", err)
	}
	if len(plain) != uncompLen {
		return alg, nil, errors.New("CompressedCertificate uncompressed length mismatch")
	}
	chain, err = parseCertificate(plain)
	return alg, chain, err
}

func parseEncryptedExtensions(body []byte, out *Outcome) error {
	r := &reader{b: body}
	extData := r.vec16()
	if r.bad {
		return errors.New("malformed EncryptedExtensions")
	}
	exts, err := parseExtensions(extData)
	if err != nil {
		return fmt.Errorf("EncryptedExtensions: %w", err)
	}
	if v, ok := exts[extALPN]; ok {
		ar := &reader{b: v}
		list := &reader{b: ar.vec16()}
		if name := list.vec8(); !list.bad {
			out.ALPN = string(name)
		}
	}
	if v, ok := exts[extSupportedGroups]; ok {
		gr := &reader{b: v}
		list := &reader{b: gr.vec16()}
		for !list.empty() && !list.bad {
			out.ServerGroups = append(out.ServerGroups, list.u16())
		}
	}
	return nil
}
