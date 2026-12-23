package rawtls

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
)

// Fixed ML-KEM sizes (FIPS 203).
const (
	mlkem768CT  = 1088
	mlkem1024CT = 1568
)

// ErrUnsupportedGroup means this client cannot generate a key share for the group.
var ErrUnsupportedGroup = errors.New("no key share generator for this group")

// keyShare is a client-side ephemeral key for one named group.
type keyShare struct {
	group  uint16
	public []byte // the key_exchange field of the ClientHello key_share entry
	// probeOnly marks a share with no private key behind it (see probeOnlyShare):
	// it can be sent and the server's answer read up to the ServerHello, but no
	// secret can be derived, so a handshake cannot be completed with it.
	probeOnly bool
	// derive turns the server's key_exchange field into the shared secret. It
	// rejects wrong lengths and invalid points the way a TLS client must.
	derive func(server []byte) ([]byte, error)
}

func concat(parts ...[]byte) []byte {
	var n int
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

type dhKey struct {
	pub  []byte
	c    ecdh.Curve
	priv *ecdh.PrivateKey
}

func newDH(c ecdh.Curve) (*dhKey, error) {
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &dhKey{pub: k.PublicKey().Bytes(), c: c, priv: k}, nil
}

// secret computes the ECDH shared secret (the x-coordinate for NIST curves).
// crypto/ecdh rejects invalid points and all-zero X25519 outputs.
func (d *dhKey) secret(peer []byte) ([]byte, error) {
	pk, err := d.c.NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return d.priv.ECDH(pk)
}

type kemKey struct {
	ek     []byte
	ctLen  int
	decaps func(ct []byte) ([]byte, error)
}

func newKEM768() (*kemKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &kemKey{ek: dk.EncapsulationKey().Bytes(), ctLen: mlkem768CT, decaps: dk.Decapsulate}, nil
}

func newKEM1024() (*kemKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return &kemKey{ek: dk.EncapsulationKey().Bytes(), ctLen: mlkem1024CT, decaps: dk.Decapsulate}, nil
}

func (k *kemKey) open(ct []byte) ([]byte, error) {
	if len(ct) != k.ctLen {
		return nil, fmt.Errorf("ML-KEM ciphertext is %d bytes, want %d", len(ct), k.ctLen)
	}
	return k.decaps(ct)
}

// hybrid builds a hybrid share. Layouts follow RFC 10024: X25519MLKEM768 puts
// the ML-KEM part first (key_exchange and secret), the NIST-curve hybrids put
// the ECDHE part first.
func hybrid(group uint16, d *dhKey, k *kemKey, ecdhFirst bool) *keyShare {
	dhLen := len(d.pub)
	want := dhLen + k.ctLen
	pub := concat(k.ek, d.pub)
	if ecdhFirst {
		pub = concat(d.pub, k.ek)
	}
	return &keyShare{group: group, public: pub, derive: func(s []byte) ([]byte, error) {
		if len(s) != want {
			return nil, fmt.Errorf("server key_exchange is %d bytes, want %d", len(s), want)
		}
		dhPart, ctPart := s[k.ctLen:], s[:k.ctLen]
		if ecdhFirst {
			dhPart, ctPart = s[:dhLen], s[dhLen:]
		}
		ss, err := k.open(ctPart)
		if err != nil {
			return nil, err
		}
		xs, err := d.secret(dhPart)
		if err != nil {
			return nil, err
		}
		if ecdhFirst {
			return concat(xs, ss), nil
		}
		return concat(ss, xs), nil
	}}
}

func ecdhShare(group uint16, c ecdh.Curve) (*keyShare, error) {
	d, err := newDH(c)
	if err != nil {
		return nil, err
	}
	return &keyShare{group: group, public: d.pub, derive: d.secret}, nil
}

func kemShare(group uint16, k *kemKey) *keyShare {
	return &keyShare{group: group, public: k.ek, derive: k.open}
}

// errProbeOnly is what derive returns for a probe-only share.
var errProbeOnly = errors.New("probe-only key share: there is no private key to derive a secret with")

// probeOnlyShare wraps a client share with no private key behind it. A probe that
// stops at the ServerHello needs only a share the server accepts as well formed:
// the group the server then selects, and the size of its share, show that it
// supports the group. The engine never derives a secret for such a share.
func probeOnlyShare(group uint16, public []byte) *keyShare {
	return &keyShare{group: group, public: public, probeOnly: true,
		derive: func([]byte) ([]byte, error) { return nil, errProbeOnly }}
}

// ProbeOnly reports whether the share for g is probe-only: a handshake with it
// stops at the ServerHello, so no server Finished is ever verified. These are the
// groups Go's standard library has no key exchange for: ML-KEM-512, which it
// lacks, and the pre-standard Kyber768 draft, which is not ML-KEM.
func ProbeOnly(g uint16) bool { return g == GroupMLKEM512 || g == GroupX25519Kyber768Draft00 }

// mlkemQ is the ML-KEM modulus (FIPS 203).
const mlkemQ = 3329

// randomEncapsulationKey returns k*384+32 bytes that pass the encapsulation-key
// checks of FIPS 203 section 7.2 (the length, and every 12-bit coefficient below
// q) without being the output of a key generation: k*256 random coefficients
// packed the way ByteEncode12 packs them, then a random 32-byte seed. k is 2 for
// ML-KEM-512. Nothing can decapsulate a ciphertext made for such a key, so it is
// good for a probe that stops at the ServerHello and for nothing else.
func randomEncapsulationKey(k int) ([]byte, error) {
	n := k * 256
	coeffs := make([]uint16, 0, n)
	buf := make([]byte, 2*n)
	for len(coeffs) < n {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		for i := 0; i+1 < len(buf) && len(coeffs) < n; i += 2 {
			if c := (uint16(buf[i]) | uint16(buf[i+1])<<8) & 0x0fff; c < mlkemQ {
				coeffs = append(coeffs, c)
			}
		}
	}
	ek := make([]byte, 0, n/2*3+32)
	for i := 0; i < n; i += 2 {
		a, b := coeffs[i], coeffs[i+1]
		ek = append(ek, byte(a), byte(a>>8)|byte(b<<4), byte(b>>4))
	}
	rho := make([]byte, 32)
	if _, err := rand.Read(rho); err != nil {
		return nil, err
	}
	return append(ek, rho...), nil
}

// newKeyShare generates an ephemeral key share for group.
func newKeyShare(group uint16) (*keyShare, error) {
	switch group {
	case GroupX25519:
		return ecdhShare(group, ecdh.X25519())
	case GroupSecp256r1:
		return ecdhShare(group, ecdh.P256())
	case GroupSecp384r1:
		return ecdhShare(group, ecdh.P384())
	case GroupSecp521r1:
		return ecdhShare(group, ecdh.P521())
	case GroupMLKEM768:
		k, err := newKEM768()
		if err != nil {
			return nil, err
		}
		return kemShare(group, k), nil
	case GroupMLKEM1024:
		k, err := newKEM1024()
		if err != nil {
			return nil, err
		}
		return kemShare(group, k), nil
	case GroupX25519MLKEM768:
		d, err := newDH(ecdh.X25519())
		if err != nil {
			return nil, err
		}
		k, err := newKEM768()
		if err != nil {
			return nil, err
		}
		return hybrid(group, d, k, false), nil
	case GroupSecp256r1MLKEM768:
		d, err := newDH(ecdh.P256())
		if err != nil {
			return nil, err
		}
		k, err := newKEM768()
		if err != nil {
			return nil, err
		}
		return hybrid(group, d, k, true), nil
	case GroupSecp384r1MLKEM1024:
		d, err := newDH(ecdh.P384())
		if err != nil {
			return nil, err
		}
		k, err := newKEM1024()
		if err != nil {
			return nil, err
		}
		return hybrid(group, d, k, true), nil
	case GroupMLKEM512:
		// Go has no ML-KEM-512, so there is no key pair to make: send a key that
		// passes the encapsulation-key checks and stop at the ServerHello.
		ek, err := randomEncapsulationKey(2)
		if err != nil {
			return nil, err
		}
		return probeOnlyShare(group, ek), nil
	case GroupX25519Kyber768Draft00:
		// draft-tls-westerbaan-xyber768d00: the X25519 share first, then the
		// Kyber768 public key, which is encoded like an ML-KEM-768 encapsulation
		// key. The server would encapsulate with round-3 Kyber, which an ML-KEM-768
		// key cannot decapsulate, so the share is probe-only.
		d, err := newDH(ecdh.X25519())
		if err != nil {
			return nil, err
		}
		k, err := newKEM768()
		if err != nil {
			return nil, err
		}
		return probeOnlyShare(group, concat(d.pub, k.ek)), nil
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupportedGroup, GroupName(group))
}

// ekOffset is where the ML-KEM encapsulation key starts in a client share of
// group g (RFC 10024 layouts), or -1 for a group without one.
func ekOffset(g uint16) int {
	switch g {
	case GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024, GroupX25519MLKEM768:
		return 0
	case GroupSecp256r1MLKEM768:
		return 65 // uncompressed P-256 point first
	case GroupSecp384r1MLKEM1024:
		return 97 // uncompressed P-384 point first
	}
	return -1
}

// invalidEK returns a probe-only copy of ks whose ML-KEM encapsulation key
// has 4095 as its first 12-bit coefficient (ByteEncode12 packs it into the
// first byte and the low four bits of the second). A share without ML-KEM is
// returned unchanged.
func invalidEK(ks *keyShare) *keyShare {
	off := ekOffset(ks.group)
	if off < 0 || len(ks.public) < off+2 {
		return ks
	}
	pub := append([]byte(nil), ks.public...)
	pub[off] = 0xff
	pub[off+1] |= 0x0f
	return probeOnlyShare(ks.group, pub)
}
