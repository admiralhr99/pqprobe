package rawtls

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
)

const (
	chachaKeySize   = 32
	chachaNonceSize = 12
	poly1305TagSize = 16
)

var (
	poly1305P    = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	poly1305Mask = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	errOpen      = errors.New("chacha20poly1305: message authentication failed")
)

// chacha20poly1305 implements RFC 8439 ChaCha20-Poly1305 AEAD using only the
// Go standard library so rawtls keeps zero extra dependencies.
type chacha20poly1305 struct {
	key [8]uint32
}

func newChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != chachaKeySize {
		return nil, errors.New("chacha20poly1305: bad key length")
	}
	var c chacha20poly1305
	for i := range c.key {
		c.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	return &c, nil
}

func (*chacha20poly1305) NonceSize() int { return chachaNonceSize }
func (*chacha20poly1305) Overhead() int  { return poly1305TagSize }

func (c *chacha20poly1305) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != chachaNonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	var otk [64]byte
	c.block(0, nonce, &otk)

	ret, out := sliceForAppend(dst, len(plaintext)+poly1305TagSize)
	ct := out[:len(plaintext)]
	c.xorKeyStream(1, nonce, ct, plaintext)

	tag := poly1305AEAD(otk[:32], additionalData, ct)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (c *chacha20poly1305) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != chachaNonceSize {
		panic("chacha20poly1305: bad nonce length")
	}
	if len(ciphertext) < poly1305TagSize {
		return nil, errOpen
	}
	ct := ciphertext[:len(ciphertext)-poly1305TagSize]
	tag := ciphertext[len(ciphertext)-poly1305TagSize:]

	var otk [64]byte
	c.block(0, nonce, &otk)

	expected := poly1305AEAD(otk[:32], additionalData, ct)
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return nil, errOpen
	}

	ret, out := sliceForAppend(dst, len(ct))
	c.xorKeyStream(1, nonce, out, ct)
	return ret, nil
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

func (c *chacha20poly1305) block(counter uint32, nonce []byte, out *[64]byte) {
	var state [16]uint32
	state[0] = 0x61707865
	state[1] = 0x3320646e
	state[2] = 0x79622d32
	state[3] = 0x6b206574
	copy(state[4:12], c.key[:])
	state[12] = counter
	state[13] = binary.LittleEndian.Uint32(nonce[0:4])
	state[14] = binary.LittleEndian.Uint32(nonce[4:8])
	state[15] = binary.LittleEndian.Uint32(nonce[8:12])

	w := state
	for i := 0; i < 10; i++ {
		quarterRound(&w[0], &w[4], &w[8], &w[12])
		quarterRound(&w[1], &w[5], &w[9], &w[13])
		quarterRound(&w[2], &w[6], &w[10], &w[14])
		quarterRound(&w[3], &w[7], &w[11], &w[15])

		quarterRound(&w[0], &w[5], &w[10], &w[15])
		quarterRound(&w[1], &w[6], &w[11], &w[12])
		quarterRound(&w[2], &w[7], &w[8], &w[13])
		quarterRound(&w[3], &w[4], &w[9], &w[14])
	}
	for i := range w {
		binary.LittleEndian.PutUint32(out[4*i:], w[i]+state[i])
	}
}

func quarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 16)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 12)
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 8)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 7)
}

func (c *chacha20poly1305) xorKeyStream(counter uint32, nonce, dst, src []byte) {
	var ks [64]byte
	for len(src) > 0 {
		c.block(counter, nonce, &ks)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ ks[i]
		}
		src = src[n:]
		dst = dst[n:]
	}
}

func poly1305AEAD(key, aad, ct []byte) [16]byte {
	var macData []byte
	macData = append(macData, aad...)
	if rem := len(aad) % 16; rem != 0 {
		macData = append(macData, make([]byte, 16-rem)...)
	}
	macData = append(macData, ct...)
	if rem := len(ct) % 16; rem != 0 {
		macData = append(macData, make([]byte, 16-rem)...)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	macData = append(macData, lens[:]...)
	return poly1305Sum(key, macData)
}

func poly1305Sum(key, msg []byte) [16]byte {
	var rBytes [16]byte
	copy(rBytes[:], key[:16])
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252

	r := setLE(rBytes[:])
	s := setLE(key[16:32])
	acc := new(big.Int)

	for len(msg) > 0 {
		n := len(msg)
		if n > 16 {
			n = 16
		}
		blk := make([]byte, n+1)
		copy(blk, msg[:n])
		blk[n] = 1
		acc.Add(acc, setLE(blk))
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305P)
		msg = msg[n:]
	}
	acc.Add(acc, s)
	acc.And(acc, poly1305Mask)

	var be, tag [16]byte
	acc.FillBytes(be[:])
	for i := 0; i < 16; i++ {
		tag[i] = be[15-i]
	}
	return tag
}

func setLE(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}
