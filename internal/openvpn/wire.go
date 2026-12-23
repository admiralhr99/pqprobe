package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Control-channel opcodes (OpenVPN's ssl_pkt.h), in the top five bits of the
// first byte; the low three bits are the key ID, always 0 here.
const (
	opControlV1           = 4
	opAckV1               = 5
	opHardResetClientV2   = 7
	opHardResetServerV2   = 8
	opHardResetClientV3   = 10 // tls-crypt-v2: carries the wrapped client key
	sessionIDLen          = 8
	headerLen             = 1 + sessionIDLen
	maxAcks               = 8  // RELIABLE_ACK_SIZE
	tagLen                = 32 // HMAC-SHA256 in tls-crypt
	replayLen             = 8  // long-form packet ID: counter and time
	maxControlPayloadSize = 1000
)

var errAuth = errors.New("control packet failed authentication")

// packet is a control packet with its protection removed.
type packet struct {
	op      byte
	session [sessionIDLen]byte
	acks    []uint32
	remote  [sessionIDLen]byte // present when acks is not empty
	id      uint32             // message ID; not in P_ACK_V1
	payload []byte
}

func (p *packet) header() []byte {
	return append([]byte{p.op << 3}, p.session[:]...)
}

// body is what follows the header in a plain packet: the ACK array, the
// remote session ID that goes with it, the message ID and the payload.
func (p *packet) body() []byte {
	b := []byte{byte(len(p.acks))}
	for _, a := range p.acks {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	if len(p.acks) > 0 {
		b = append(b, p.remote[:]...)
	}
	if p.op != opAckV1 {
		b = binary.BigEndian.AppendUint32(b, p.id)
	}
	return append(b, p.payload...)
}

// parseBody fills p from the body of a plain packet.
func (p *packet) parseBody(b []byte) error {
	if len(b) < 1 {
		return errors.New("short control packet")
	}
	n := int(b[0])
	b = b[1:]
	if n > maxAcks || len(b) < 4*n {
		return errors.New("bad ACK array")
	}
	p.acks = nil
	for i := 0; i < n; i++ {
		p.acks = append(p.acks, binary.BigEndian.Uint32(b[4*i:]))
	}
	b = b[4*n:]
	if n > 0 {
		if len(b) < sessionIDLen {
			return errors.New("short remote session ID")
		}
		copy(p.remote[:], b)
		b = b[sessionIDLen:]
	}
	if p.op != opAckV1 {
		if len(b) < 4 {
			return errors.New("short message ID")
		}
		p.id = binary.BigEndian.Uint32(b)
		b = b[4:]
	}
	p.payload = append([]byte(nil), b...)
	return nil
}

// seal encodes p with the protection w asks for. replay is the long-form
// packet ID (counter, then time) that tls-auth and tls-crypt carry.
func (w *Wrap) seal(p *packet, replay [replayLen]byte) []byte {
	hdr, body := p.header(), p.body()
	switch w.Mode {
	case "tls-auth":
		m := hmac.New(w.digest, w.authOut)
		m.Write(replay[:])
		m.Write(hdr)
		m.Write(body)
		out := append(hdr, m.Sum(nil)...)
		out = append(out, replay[:]...)
		return append(out, body...)
	case "tls-crypt", "tls-crypt-v2":
		m := hmac.New(sha256.New, w.macOut)
		m.Write(hdr)
		m.Write(replay[:])
		m.Write(body)
		tag := m.Sum(nil)
		out := append(hdr, replay[:]...)
		out = append(out, tag...)
		out = append(out, ctr(w.encOut, tag[:aes.BlockSize], body)...)
		if p.op == opHardResetClientV3 {
			out = append(out, w.wkc...)
		}
		return out
	}
	return append(hdr, body...)
}

// open decodes a packet the server sent, checking its protection.
func (w *Wrap) open(b []byte) (*packet, error) {
	if len(b) < headerLen {
		return nil, errors.New("short packet")
	}
	p := &packet{op: b[0] >> 3}
	copy(p.session[:], b[1:headerLen])
	hdr, rest := b[:headerLen], b[headerLen:]
	switch w.Mode {
	case "tls-auth":
		hs := len(w.authIn)
		if len(rest) < hs+replayLen {
			return nil, errAuth
		}
		mac, replay, body := rest[:hs], rest[hs:hs+replayLen], rest[hs+replayLen:]
		m := hmac.New(w.digest, w.authIn)
		m.Write(replay)
		m.Write(hdr)
		m.Write(body)
		if !hmac.Equal(m.Sum(nil), mac) {
			return nil, errAuth
		}
		rest = body
	case "tls-crypt", "tls-crypt-v2":
		if len(rest) < replayLen+tagLen {
			return nil, errAuth
		}
		replay, tag, ct := rest[:replayLen], rest[replayLen:replayLen+tagLen], rest[replayLen+tagLen:]
		body := ctr(w.encIn, tag[:aes.BlockSize], ct)
		m := hmac.New(sha256.New, w.macIn)
		m.Write(hdr)
		m.Write(replay)
		m.Write(body)
		if !hmac.Equal(m.Sum(nil), tag) {
			return nil, errAuth
		}
		rest = body
	}
	if err := p.parseBody(rest); err != nil {
		return nil, fmt.Errorf("opcode %d: %w", p.op, err)
	}
	return p, nil
}

// ctr is AES-256-CTR with the given IV.
func ctr(key, iv, in []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // keys are always 32 bytes
	}
	out := make([]byte, len(in))
	cipher.NewCTR(blk, iv).XORKeyStream(out, in)
	return out
}
