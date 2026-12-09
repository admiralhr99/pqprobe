package rawtls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
)

// suiteParams are the per-cipher-suite constants the key schedule needs.
type suiteParams struct {
	id     uint16
	keyLen int
	hash   func() hash.Hash
}

func suiteFor(id uint16) (suiteParams, bool) {
	switch id {
	case SuiteAES128GCMSHA256:
		return suiteParams{id, 16, sha256.New}, true
	case SuiteAES256GCMSHA384:
		return suiteParams{id, 32, sha512.New384}, true
	case SuiteChaCha20Poly1305SHA256:
		return suiteParams{id, 32, sha256.New}, true
	}
	return suiteParams{}, false
}

func hashOf(h func() hash.Hash, b []byte) []byte {
	x := h()
	x.Write(b)
	return x.Sum(nil)
}

// hkdfExtract is HKDF-Extract (RFC 5869); a nil salt means HashLen zero bytes.
func hkdfExtract(h func() hash.Hash, salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, h().Size())
	}
	m := hmac.New(h, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// hkdfExpand is HKDF-Expand (RFC 5869).
func hkdfExpand(h func() hash.Hash, prk, info []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(h, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// expandLabel is HKDF-Expand-Label (RFC 8446 section 7.1).
func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+len(context))
	info = append(info, byte(n>>8), byte(n), byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(h, secret, info, n)
}

// deriveSecret is Derive-Secret over the raw transcript bytes.
func deriveSecret(h func() hash.Hash, secret []byte, label string, transcript []byte) []byte {
	return expandLabel(h, secret, label, hashOf(h, transcript), h().Size())
}

// keys holds the handshake-stage secrets of one connection.
type keys struct {
	sp       suiteParams
	hsSecret []byte
	cHS, sHS []byte
}

// handshakeKeys runs the schedule up to the handshake traffic secrets. There is
// no PSK, so the early secret is extracted from zero bytes.
func handshakeKeys(sp suiteParams, ecdhe, transcriptCHSH []byte) *keys {
	zero := make([]byte, sp.hash().Size())
	early := hkdfExtract(sp.hash, nil, zero)
	derived := deriveSecret(sp.hash, early, "derived", nil)
	hs := hkdfExtract(sp.hash, derived, ecdhe)
	return &keys{
		sp:       sp,
		hsSecret: hs,
		cHS:      deriveSecret(sp.hash, hs, "c hs traffic", transcriptCHSH),
		sHS:      deriveSecret(sp.hash, hs, "s hs traffic", transcriptCHSH),
	}
}

// clientAppSecret derives the client application traffic secret; the
// transcript runs through the server Finished.
func (k *keys) clientAppSecret(transcript []byte) []byte {
	zero := make([]byte, k.sp.hash().Size())
	derived := deriveSecret(k.sp.hash, k.hsSecret, "derived", nil)
	master := hkdfExtract(k.sp.hash, derived, zero)
	return deriveSecret(k.sp.hash, master, "c ap traffic", transcript)
}

// finishedMAC computes Finished verify_data for the given base secret.
func (k *keys) finishedMAC(secret, transcript []byte) []byte {
	fk := expandLabel(k.sp.hash, secret, "finished", nil, k.sp.hash().Size())
	m := hmac.New(k.sp.hash, fk)
	m.Write(hashOf(k.sp.hash, transcript))
	return m.Sum(nil)
}

// recCipher protects or opens TLS 1.3 records with one traffic secret.
type recCipher struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecCipher(sp suiteParams, secret []byte) (*recCipher, error) {
	key := expandLabel(sp.hash, secret, "key", nil, sp.keyLen)
	iv := expandLabel(sp.hash, secret, "iv", nil, 12)
	var (
		aead cipher.AEAD
		err  error
	)
	if sp.id == SuiteChaCha20Poly1305SHA256 {
		aead, err = newChaCha20Poly1305(key)
	} else {
		var block cipher.Block
		block, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return nil, err
	}
	return &recCipher{aead: aead, iv: iv}, nil
}

func (c *recCipher) nonce() []byte {
	n := append([]byte(nil), c.iv...)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(c.seq >> (8 * i))
	}
	return n
}

// open decrypts one record body; hdr is the 5-byte record header (the AAD).
func (c *recCipher) open(hdr, body []byte) ([]byte, error) {
	pt, err := c.aead.Open(nil, c.nonce(), body, hdr)
	if err != nil {
		return nil, err
	}
	c.seq++
	return pt, nil
}

// seal protects inner (content followed by its content-type byte) and returns
// the complete record.
func (c *recCipher) seal(inner []byte) []byte {
	n := len(inner) + c.aead.Overhead()
	hdr := []byte{recAppData, 3, 3, byte(n >> 8), byte(n)}
	ct := c.aead.Seal(nil, c.nonce(), inner, hdr)
	c.seq++
	return append(hdr, ct...)
}
