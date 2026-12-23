// Package ikeprobe reads an IKEv2 responder's key-exchange choices from
// IKE_SA_INIT exchanges, unauthenticated and read-only: every probe sends one
// IKE_SA_INIT request and reads the response, and none goes further, so no
// IKE SA is ever authenticated or installed.
//
// Post-quantum IKEv2 is ML-KEM as an additional key exchange (RFC 9370,
// draft-ietf-ipsecme-ikev2-mlkem): the IKE_SA_INIT proposal carries a classical
// KE transform and an ADDKE transform with ML-KEM, and the responder's choice
// shows in its SA payload before any ML-KEM bytes are exchanged (those follow
// in IKE_INTERMEDIATE). ML-KEM can also be the KE transform of IKE_SA_INIT
// itself, which the thorough profile tries.
package ikeprobe

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 7296 defines NAT detection hashes with SHA-1
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Payload types (RFC 7296 section 3.2).
const (
	plNone     = 0
	plSA       = 33
	plKE       = 34
	plNonce    = 40
	plNotify   = 41
	plVendorID = 43
	plCertReq  = 38
)

// Transform types: RFC 7296 section 3.3.2, and RFC 9370 for ADDKE1..ADDKE7.
const (
	trENCR  = 1
	trPRF   = 2
	trINTEG = 3
	trKE    = 4
	trADDKE = 6 // ADDKE1; ADDKE2..7 are 7..12
)

// Key exchange method IDs (IANA "Transform Type 4").
const (
	KEMODP1024 = 2
	KEMODP2048 = 14
	KEMODP3072 = 15
	KEMODP4096 = 16
	KEECP256   = 19
	KEECP384   = 20
	KEECP521   = 21
	KECurve255 = 31
	KECurve448 = 32
	KEMLKEM512 = 35 // draft-ietf-ipsecme-ikev2-mlkem
	KEMLKEM768 = 36
	KEMLKEM1k  = 37
	KENone     = 0
)

// Notify message types.
const (
	nNoProposalChosen    = 14
	nInvalidKEPayload    = 17
	nInvalidSyntax       = 7
	nCookie              = 16390
	nNATSourceIP         = 16388
	nNATDestIP           = 16389
	nRedirectSupported   = 16406
	nChildless           = 16418
	nFragmentation       = 16430
	nSignatureHashAlgs   = 16431
	nUsePPK              = 16435
	nIntermediateSupport = 16438
)

// Encryption, PRF and integrity transform IDs.
const (
	encrAESCBC    = 12
	encrAESGCM16  = 20
	encrChaCha    = 28
	prfSHA1       = 2
	prfSHA256     = 5
	prfSHA384     = 6
	prfSHA512     = 7
	integSHA1     = 2
	integSHA256   = 12
	integSHA384   = 13
	integSHA512   = 14
	attrKeyLength = 14
)

var keNames = map[uint16]string{
	KEMODP1024: "modp1024", KEMODP2048: "modp2048", KEMODP3072: "modp3072", KEMODP4096: "modp4096",
	KEECP256: "ecp256", KEECP384: "ecp384", KEECP521: "ecp521", KECurve255: "curve25519", KECurve448: "curve448",
	KEMLKEM512: "ML-KEM-512", KEMLKEM768: "ML-KEM-768", KEMLKEM1k: "ML-KEM-1024", KENone: "none",
}

// KEName names a key exchange method.
func KEName(id uint16) string {
	if n, ok := keNames[id]; ok {
		return n
	}
	return fmt.Sprintf("KE#%d", id)
}

// IsMLKEM reports whether id is an ML-KEM key exchange method.
func IsMLKEM(id uint16) bool { return id == KEMLKEM512 || id == KEMLKEM768 || id == KEMLKEM1k }

var encrNames = map[uint16]string{encrAESCBC: "AES-CBC", encrAESGCM16: "AES-GCM-16", encrChaCha: "ChaCha20-Poly1305", 3: "3DES"}
var prfNames = map[uint16]string{prfSHA1: "PRF-HMAC-SHA1", prfSHA256: "PRF-HMAC-SHA2-256", prfSHA384: "PRF-HMAC-SHA2-384", prfSHA512: "PRF-HMAC-SHA2-512"}

// transform is one transform substructure.
type transform struct {
	typ    byte
	id     uint16
	keyLen uint16 // the Key Length attribute, 0 when absent
}

// proposal is one IKE proposal.
type proposal struct {
	num        byte
	transforms []transform
}

func (p proposal) ke() []uint16 { return p.ids(trKE) }

func (p proposal) ids(typ byte) []uint16 {
	var out []uint16
	for _, t := range p.transforms {
		if t.typ == typ {
			out = append(out, t.id)
		}
	}
	return out
}

func (p proposal) encode(last bool) []byte {
	var body []byte
	for i, t := range p.transforms {
		var attrs []byte
		if t.keyLen != 0 {
			attrs = binary.BigEndian.AppendUint16(attrs, 0x8000|attrKeyLength)
			attrs = binary.BigEndian.AppendUint16(attrs, t.keyLen)
		}
		more := byte(3)
		if i == len(p.transforms)-1 {
			more = 0
		}
		tb := []byte{more, 0, 0, 0, t.typ, 0}
		binary.BigEndian.PutUint16(tb[2:], uint16(8+len(attrs)))
		tb = binary.BigEndian.AppendUint16(tb, t.id)
		body = append(body, append(tb, attrs...)...)
	}
	more := byte(2)
	if last {
		more = 0
	}
	h := []byte{more, 0, 0, 0, p.num, 1 /* IKE */, 0 /* SPI size */, byte(len(p.transforms))}
	binary.BigEndian.PutUint16(h[2:], uint16(8+len(body)))
	return append(h, body...)
}

// payload is one generic payload of a message.
type payload struct {
	typ  byte
	body []byte
}

// request is an IKE_SA_INIT request.
type request struct {
	spi       [8]byte
	proposals []proposal
	keGroup   uint16
	keData    []byte
	nonce     []byte
	cookie    []byte
	addke     bool // also send INTERMEDIATE_EXCHANGE_SUPPORTED (RFC 9370 requires it)
	ppk       bool // also send USE_PPK (RFC 8784)
	local     netip.AddrPort
	remote    netip.AddrPort
}

func notify(typ uint16, data []byte) payload {
	b := []byte{0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:], typ)
	return payload{plNotify, append(b, data...)}
}

// natHash is the NAT detection hash of RFC 7296 section 2.23.
func natHash(spi [8]byte, ap netip.AddrPort) []byte {
	h := sha1.New() //nolint:gosec
	h.Write(spi[:])
	h.Write(make([]byte, 8)) // SPIr is zero in the request
	ip := ap.Addr().Unmap()
	h.Write(ip.AsSlice())
	_ = binary.Write(h, binary.BigEndian, ap.Port())
	return h.Sum(nil)
}

func (r *request) encode() []byte {
	var pls []payload
	if r.cookie != nil {
		pls = append(pls, notify(nCookie, r.cookie))
	}
	var sa []byte
	for i, p := range r.proposals {
		sa = append(sa, p.encode(i == len(r.proposals)-1)...)
	}
	ke := binary.BigEndian.AppendUint16(nil, r.keGroup)
	ke = append(ke, 0, 0)
	pls = append(pls, payload{plSA, sa}, payload{plKE, append(ke, r.keData...)}, payload{plNonce, r.nonce})
	if r.local.IsValid() && r.remote.IsValid() {
		pls = append(pls, notify(nNATSourceIP, natHash(r.spi, r.local)), notify(nNATDestIP, natHash(r.spi, r.remote)))
	}
	pls = append(pls, notify(nFragmentation, nil),
		notify(nSignatureHashAlgs, []byte{0, 2, 0, 3, 0, 4, 0, 5}))
	if r.addke {
		pls = append(pls, notify(nIntermediateSupport, nil))
	}
	if r.ppk {
		pls = append(pls, notify(nUsePPK, nil))
	}
	var body []byte
	for i, p := range pls {
		next := byte(plNone)
		if i+1 < len(pls) {
			next = pls[i+1].typ
		}
		h := []byte{next, 0, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(4+len(p.body)))
		body = append(body, append(h, p.body...)...)
	}
	hdr := make([]byte, 28)
	copy(hdr, r.spi[:])
	hdr[16] = pls[0].typ
	hdr[17] = 0x20 // IKEv2
	hdr[18] = 34   // IKE_SA_INIT
	hdr[19] = 0x08 // Initiator
	binary.BigEndian.PutUint32(hdr[24:], uint32(28+len(body)))
	return append(hdr, body...)
}

// response is what an IKE_SA_INIT response says.
type response struct {
	spiR     [8]byte
	selected *proposal
	keGroup  uint16
	keLen    int
	notifies map[uint16][]byte
	errors   []uint16 // error notify types (below 16384)
	vendors  int
}

var errNotIKE = errors.New("not an IKEv2 IKE_SA_INIT response")

// parseResponse decodes an IKE_SA_INIT response to the request with spi.
func parseResponse(b []byte, spi [8]byte) (*response, error) {
	if len(b) < 28 || [8]byte(b[:8]) != spi || b[17]>>4 != 2 || b[18] != 34 || b[19]&0x20 == 0 {
		return nil, errNotIKE
	}
	if n := binary.BigEndian.Uint32(b[24:]); int(n) > len(b) || n < 28 {
		return nil, errors.New("IKE message length does not match")
	} else {
		b = b[:n]
	}
	r := &response{notifies: map[uint16][]byte{}}
	copy(r.spiR[:], b[8:16])
	next, rest := b[16], b[28:]
	for next != plNone {
		if len(rest) < 4 {
			return nil, errors.New("truncated payload header")
		}
		typ := next
		next = rest[0]
		l := int(binary.BigEndian.Uint16(rest[2:]))
		if l < 4 || l > len(rest) {
			return nil, errors.New("bad payload length")
		}
		body := rest[4:l]
		rest = rest[l:]
		switch typ {
		case plSA:
			p, err := parseSA(body)
			if err != nil {
				return nil, err
			}
			r.selected = p
		case plKE:
			if len(body) < 4 {
				return nil, errors.New("short KE payload")
			}
			r.keGroup, r.keLen = binary.BigEndian.Uint16(body), len(body)-4
		case plNotify:
			if len(body) < 4 {
				return nil, errors.New("short notify payload")
			}
			spiSize := int(body[1])
			nt := binary.BigEndian.Uint16(body[2:])
			if 4+spiSize > len(body) {
				return nil, errors.New("short notify SPI")
			}
			r.notifies[nt] = append([]byte(nil), body[4+spiSize:]...)
			if nt < 16384 {
				r.errors = append(r.errors, nt)
			}
		case plVendorID:
			r.vendors++
		}
	}
	return r, nil
}

// parseSA reads the single proposal of a response SA payload.
func parseSA(b []byte) (*proposal, error) {
	if len(b) < 8 {
		return nil, errors.New("short SA payload")
	}
	l := int(binary.BigEndian.Uint16(b[2:]))
	if l < 8 || l > len(b) {
		return nil, errors.New("bad proposal length")
	}
	p := &proposal{num: b[4]}
	spi := int(b[6])
	if 8+spi > l {
		return nil, errors.New("bad proposal SPI size")
	}
	n := int(b[7])
	t := b[8+spi : l]
	for i := 0; i < n; i++ {
		if len(t) < 8 {
			return nil, errors.New("short transform")
		}
		tl := int(binary.BigEndian.Uint16(t[2:]))
		if tl < 8 || tl > len(t) {
			return nil, errors.New("bad transform length")
		}
		tr := transform{typ: t[4], id: binary.BigEndian.Uint16(t[6:])}
		for a := t[8:tl]; len(a) >= 4; {
			at := binary.BigEndian.Uint16(a)
			if at&0x8000 != 0 {
				if at&0x7fff == attrKeyLength {
					tr.keyLen = binary.BigEndian.Uint16(a[2:])
				}
				a = a[4:]
				continue
			}
			al := int(binary.BigEndian.Uint16(a[2:]))
			if 4+al > len(a) {
				break
			}
			a = a[4+al:]
		}
		p.transforms = append(p.transforms, tr)
		t = t[tl:]
	}
	return p, nil
}

func randomSPI() [8]byte {
	var s [8]byte
	for s == [8]byte{} {
		_, _ = rand.Read(s[:])
	}
	return s
}
