package sshprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// Message numbers the key-exchange probe sends or recognises.
const (
	msgDisconnect    = 1 // RFC 4253 section 11.1
	msgIgnore        = 2
	msgUnimplemented = 3
	msgDebug         = 4
	// msgKexClientInit and msgKexServerReply are SSH_MSG_KEX_ECDH_INIT/REPLY for
	// the classical ECDH methods (RFC 5656, RFC 8731) and SSH_MSG_KEX_HYBRID_INIT/
	// REPLY for the ML-KEM hybrids (RFC 10042): both families use 30 and 31.
	msgKexClientInit  = 30
	msgKexServerReply = 31
)

var errWire = errors.New("malformed SSH data")

// wire reads SSH wire types (RFC 4251 section 5) from a byte slice. The first
// error sticks, so a parser can read every field and check err once.
type wire struct {
	b   []byte
	err error
}

func (w *wire) fail() {
	if w.err == nil {
		w.err = errWire
	}
}

func (w *wire) byte() byte {
	if len(w.b) < 1 {
		w.fail()
		return 0
	}
	v := w.b[0]
	w.b = w.b[1:]
	return v
}

func (w *wire) uint32() uint32 {
	if len(w.b) < 4 {
		w.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(w.b)
	w.b = w.b[4:]
	return v
}

func (w *wire) string() []byte {
	n := w.uint32()
	if w.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(w.b)) {
		w.fail()
		return nil
	}
	s := w.b[:n:n]
	w.b = w.b[n:]
	return s
}

// mpint reads a non-negative multiple-precision integer; negative values are
// rejected because none of the key or signature formats pqprobe reads use them.
func (w *wire) mpint() *big.Int {
	s := w.string()
	if w.err != nil {
		return nil
	}
	if len(s) > 0 && s[0]&0x80 != 0 {
		w.fail()
		return nil
	}
	return new(big.Int).SetBytes(s)
}

// done reports whether everything was consumed without error.
func (w *wire) done() bool { return w.err == nil && len(w.b) == 0 }

func appendUint32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

func appendString(b, s []byte) []byte {
	b = appendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func appendNameList(b []byte, l []string) []byte {
	return appendString(b, []byte(strings.Join(l, ",")))
}

// appendMpint appends the mpint for the unsigned big-endian magnitude mag.
func appendMpint(b, mag []byte) []byte {
	for len(mag) > 0 && mag[0] == 0 {
		mag = mag[1:]
	}
	if len(mag) == 0 {
		return appendUint32(b, 0)
	}
	if mag[0]&0x80 != 0 {
		b = appendUint32(b, uint32(len(mag)+1))
		b = append(b, 0)
	} else {
		b = appendUint32(b, uint32(len(mag)))
	}
	return append(b, mag...)
}

// marshalKexInit encodes a KEXINIT payload with a fresh random cookie, empty
// language lists, first_kex_packet_follows false and the reserved word zero.
func marshalKexInit(ki *KexInit) ([]byte, error) {
	p := []byte{msgKexInit}
	var cookie [16]byte
	if _, err := rand.Read(cookie[:]); err != nil {
		return nil, err
	}
	p = append(p, cookie[:]...)
	for _, l := range [][]string{ki.Kex, ki.HostKeys, ki.EncC2S, ki.EncS2C, ki.MacC2S, ki.MacS2C, ki.CompC2S, ki.CompS2C, nil, nil} {
		p = appendNameList(p, l)
	}
	p = append(p, 0)
	return appendUint32(p, 0), nil
}

// writePacket sends payload as an unencrypted SSH binary packet (RFC 4253
// section 6): length, padding length, payload, random padding of at least 4
// bytes so the whole packet is a multiple of 8.
func writePacket(w io.Writer, payload []byte) error {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	buf := make([]byte, 0, 5+len(payload)+pad)
	buf = appendUint32(buf, uint32(1+len(payload)+pad))
	buf = append(buf, byte(pad))
	buf = append(buf, payload...)
	padding := make([]byte, pad)
	if _, err := rand.Read(padding); err != nil {
		return err
	}
	buf = append(buf, padding...)
	_, err := w.Write(buf)
	return err
}

// cleanText makes text that came from a server safe to print: control
// characters (including terminal escape sequences) become '?', and the result
// is capped so a hostile banner cannot flood the output.
func cleanText(s string) string { return safetext.Clean(s, 240) }
