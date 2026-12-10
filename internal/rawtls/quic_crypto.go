package rawtls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const quicVersion1 uint32 = 0x00000001 // the only version probed

const (
	minInitialPacket = 1200 // RFC 9000 section 14.1: client Initial datagrams
	aeadTagLen       = 16
)

// RFC 9001 section 5.2 Initial salt for QUIC v1.
var initialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

type initialKeys struct {
	secret []byte
	key    []byte
	iv     []byte
	hpKey  []byte
	aead   cipher.AEAD
	hp     cipher.Block
}

func quicHKDFExtract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func quicHKDFExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context

	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha256.New, secret)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func deriveInitialKeys(dcid []byte, server bool) (*initialKeys, error) {
	initialSecret := quicHKDFExtract(initialSaltV1, dcid)
	label := "client in"
	if server {
		label = "server in"
	}
	secret := quicHKDFExpandLabel(initialSecret, label, 32)
	key := quicHKDFExpandLabel(secret, "quic key", 16)
	iv := quicHKDFExpandLabel(secret, "quic iv", 12)
	hpKey := quicHKDFExpandLabel(secret, "quic hp", 16)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &initialKeys{
		secret: secret,
		key:    key,
		iv:     iv,
		hpKey:  hpKey,
		aead:   aead,
		hp:     hp,
	}, nil
}

func (k *initialKeys) nonce(pn uint64) []byte {
	n := append([]byte(nil), k.iv...)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

func (k *initialKeys) hpMask(sample []byte) [16]byte {
	var mask [16]byte
	k.hp.Encrypt(mask[:], sample[:16])
	return mask
}

// sealInitial constructs, encrypts and header-protects a QUIC v1 Initial
// packet with a 2-byte packet number. When padTo > 0, PADDING (0x00) frames
// are appended to payload so the final packet is at least padTo bytes.
func sealInitial(keys *initialKeys, dcid, scid, token []byte, pn uint32, payload []byte, padTo int) ([]byte, error) {
	const pnLen = 2
	// Build prefix up to Token to compute exact padding needed.
	var prefix []byte
	prefix = append(prefix, 0xc0|(pnLen-1)) // Long header, fixed=1, type=Initial(0), pnLen=2
	prefix = binary.BigEndian.AppendUint32(prefix, quicVersion1)
	prefix = append(prefix, byte(len(dcid)))
	prefix = append(prefix, dcid...)
	prefix = append(prefix, byte(len(scid)))
	prefix = append(prefix, scid...)
	prefix = appendVarint(prefix, uint64(len(token)))
	prefix = append(prefix, token...)

	// Ensure payload + pnLen + aeadTagLen produces at least 20 bytes after
	// pnOffset (4 bytes + 16-byte HP sample), and meets padTo if requested.
	plain := append([]byte(nil), payload...)
	minPlain := 4 - pnLen
	if len(plain) < minPlain {
		plain = append(plain, make([]byte, minPlain-len(plain))...)
	}
	if padTo > 0 {
		// Estimate with 2-byte Length varint (valid for lengths 64..16383).
		estLenField := varintLen(uint64(pnLen + len(plain) + aeadTagLen))
		total := len(prefix) + estLenField + pnLen + len(plain) + aeadTagLen
		if total < padTo {
			need := padTo - total
			// Re-check if growing plain bumps Length varint from 1 to 2 bytes.
			newLenField := varintLen(uint64(pnLen + len(plain) + need + aeadTagLen))
			if newLenField > estLenField {
				need -= (newLenField - estLenField)
			}
			if need > 0 {
				plain = append(plain, make([]byte, need)...)
			}
		}
	}

	hdr := append([]byte(nil), prefix...)
	hdr = appendVarint(hdr, uint64(pnLen+len(plain)+aeadTagLen))
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(pn))

	ct := keys.aead.Seal(nil, keys.nonce(uint64(pn)), plain, hdr)
	pkt := append(hdr, ct...)

	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(pkt) {
		return nil, errors.New("initial packet too short for header protection sample")
	}
	mask := keys.hpMask(pkt[sampleOffset : sampleOffset+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt, nil
}

// openInitial parses, removes header protection from, and decrypts the first
// QUIC v1 Initial packet at the start of pkt. It returns the packet number,
// decrypted frame payload, and exact number of bytes consumed (so callers can
// handle coalesced UDP datagrams).
func openInitial(pkt []byte, keys *initialKeys) (pn uint32, payload []byte, consumed int, err error) {
	if len(pkt) < 7 {
		return 0, nil, 0, errors.New("short QUIC packet")
	}
	if pkt[0]&0x80 == 0 {
		return 0, nil, 0, errors.New("not a QUIC long header packet")
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != quicVersion1 {
		return 0, nil, 0, fmt.Errorf("unexpected QUIC version 0x%08x", ver)
	}
	if (pkt[0]>>4)&0x03 != 0 {
		return 0, nil, 0, fmt.Errorf("not an Initial packet (type %d)", (pkt[0]>>4)&0x03)
	}
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if pos+dcidLen >= len(pkt) {
		return 0, nil, 0, errors.New("truncated DCID")
	}
	pos += dcidLen
	scidLen := int(pkt[pos])
	pos++
	if pos+scidLen > len(pkt) {
		return 0, nil, 0, errors.New("truncated SCID")
	}
	pos += scidLen

	tokLen, n, ok := readVarint(pkt[pos:])
	if !ok || tokLen > uint64(len(pkt)-pos-n) {
		return 0, nil, 0, errors.New("truncated Initial token")
	}
	pos += n + int(tokLen)

	pktLen, n, ok := readVarint(pkt[pos:])
	if !ok || pktLen < aeadTagLen+1 || pktLen > uint64(len(pkt)-pos-n) {
		return 0, nil, 0, errors.New("truncated Initial length")
	}
	pos += n
	pnOffset := pos
	end := pnOffset + int(pktLen)

	sampleOffset := pnOffset + 4
	if sampleOffset+16 > end {
		return 0, nil, 0, errors.New("initial packet too short for header protection sample")
	}
	mask := keys.hpMask(pkt[sampleOffset : sampleOffset+16])

	// Work on a copy of the unprotected header so we don't mutate caller's slice.
	first := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if pnOffset+pnLen+aeadTagLen > end {
		return 0, nil, 0, errors.New("initial packet too short for packet number and tag")
	}
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = first
	for i := 0; i < pnLen; i++ {
		aad[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint32(aad[pnOffset+i])
	}

	ct := pkt[pnOffset+pnLen : end]
	plain, err := keys.aead.Open(nil, keys.nonce(uint64(pn)), ct, aad)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("initial packet AEAD open: %w", err)
	}
	return pn, plain, end, nil
}
