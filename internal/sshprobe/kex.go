package sshprobe

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
)

// curveKind selects the classical half of a key exchange method.
type curveKind int

const (
	curveX25519 curveKind = iota
	curveP256
	curveP384
)

func (c curveKind) ecdh() ecdh.Curve {
	switch c {
	case curveP256:
		return ecdh.P256()
	case curveP384:
		return ecdh.P384()
	}
	return ecdh.X25519()
}

func (c curveKind) elliptic() elliptic.Curve {
	switch c {
	case curveP256:
		return elliptic.P256()
	case curveP384:
		return elliptic.P384()
	}
	return nil
}

// kexMethod describes one key exchange method pqprobe can run.
type kexMethod struct {
	name  string
	hash  func() hash.Hash
	mlkem int // 768 or 1024 for the hybrids, 0 for a classical method
	curve curveKind
}

func (m kexMethod) hybrid() bool { return m.mlkem != 0 }

// hybridMethods are the ML-KEM hybrids of RFC 10042 (SSH_MSG_KEX_HYBRID_*).
// The ML-KEM part comes first in both C_INIT and S_REPLY.
var hybridMethods = []kexMethod{
	{name: "mlkem768x25519-sha256", hash: sha256.New, mlkem: 768, curve: curveX25519},
	{name: "mlkem768nistp256-sha256", hash: sha256.New, mlkem: 768, curve: curveP256},
	{name: "mlkem1024nistp384-sha384", hash: sha512.New384, mlkem: 1024, curve: curveP384},
}

// controlMethods are classical methods used only to tell "the server refuses
// pqprobe's hybrid exchange" apart from "the server refuses pqprobe", and to
// fetch a verified host key for known_hosts when no runnable hybrid is offered.
var controlMethods = []kexMethod{
	{name: "curve25519-sha256", hash: sha256.New, curve: curveX25519},
	{name: "curve25519-sha256@libssh.org", hash: sha256.New, curve: curveX25519},
	{name: "ecdh-sha2-nistp256", hash: sha256.New, curve: curveP256},
	{name: "ecdh-sha2-nistp384", hash: sha512.New384, curve: curveP384},
}

func hybridByName(name string) (kexMethod, bool) {
	for _, m := range hybridMethods {
		if m.name == name {
			return m, true
		}
	}
	return kexMethod{}, false
}

// kexClient holds the client's ephemeral keys for one exchange.
type kexClient struct {
	m      kexMethod
	dk768  *mlkem.DecapsulationKey768
	dk1024 *mlkem.DecapsulationKey1024
	priv   *ecdh.PrivateKey
	init   []byte // C_INIT for the hybrids, Q_C for the classical methods
}

func newKexClient(m kexMethod) (*kexClient, error) {
	c := &kexClient{m: m}
	var err error
	if c.priv, err = m.curve.ecdh().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	switch m.mlkem {
	case 768:
		if c.dk768, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
		c.init = append(c.init, c.dk768.EncapsulationKey().Bytes()...)
	case 1024:
		if c.dk1024, err = mlkem.GenerateKey1024(); err != nil {
			return nil, err
		}
		c.init = append(c.init, c.dk1024.EncapsulationKey().Bytes()...)
	}
	c.init = append(c.init, c.priv.PublicKey().Bytes()...)
	return c, nil
}

// ctLen is the length of the ML-KEM ciphertext at the front of S_REPLY.
func (m kexMethod) ctLen() int {
	switch m.mlkem {
	case 768:
		return mlkem.CiphertextSize768
	case 1024:
		return mlkem.CiphertextSize1024
	}
	return 0
}

// parsePoint decodes the server's classical public value. RFC 5656 lets NIST
// points be sent compressed (SEC 1), so both forms are accepted; X25519 is
// exactly 32 bytes.
func parsePoint(c curveKind, raw []byte) (*ecdh.PublicKey, error) {
	if c == curveX25519 {
		if len(raw) != 32 {
			return nil, fmt.Errorf("X25519 public value is %d bytes, want 32", len(raw))
		}
	} else {
		el := c.elliptic()
		size := (el.Params().BitSize + 7) / 8
		if len(raw) == 1+size { // compressed
			x, y := elliptic.UnmarshalCompressed(el, raw)
			if x == nil {
				return nil, errors.New("invalid compressed curve point")
			}
			raw = make([]byte, 1+2*size)
			raw[0] = 4
			x.FillBytes(raw[1 : 1+size])
			y.FillBytes(raw[1+size:])
		}
	}
	return c.ecdh().NewPublicKey(raw)
}

// secret derives the shared secret from the server's reply value. For a
// hybrid it is HASH(K_PQ || K_CL) with the method's hash; for a classical
// control method it is the raw ECDH output, which the caller encodes as an
// mpint. K_CL is the fixed-size big-endian x-coordinate for NIST curves and the
// 32-byte X25519 output.
func (c *kexClient) secret(sReply []byte) ([]byte, error) {
	cl := sReply
	var kpq []byte
	if n := c.m.ctLen(); n > 0 {
		if len(sReply) < n {
			return nil, fmt.Errorf("server value is %d bytes, shorter than the %d-byte ML-KEM ciphertext", len(sReply), n)
		}
		var err error
		if c.m.mlkem == 768 {
			kpq, err = c.dk768.Decapsulate(sReply[:n])
		} else {
			kpq, err = c.dk1024.Decapsulate(sReply[:n])
		}
		if err != nil {
			return nil, fmt.Errorf("ML-KEM decapsulation: %w", err)
		}
		cl = sReply[n:]
	}
	pub, err := parsePoint(c.m.curve, cl)
	if err != nil {
		return nil, fmt.Errorf("classical public value: %w", err)
	}
	kcl, err := c.priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("classical agreement: %w", err)
	}
	if !c.m.hybrid() {
		return kcl, nil
	}
	h := c.m.hash()
	h.Write(kpq)
	h.Write(kcl)
	return h.Sum(nil), nil
}

// exchangeHash is H of RFC 4253 section 8: the hash of V_C, V_S, I_C, I_S, K_S,
// the client's and server's values and K, each as an SSH string. The hybrids
// encode K as a string (RFC 10042); the classical methods encode it as an mpint
// (RFC 5656, RFC 8731).
func exchangeHash(m kexMethod, vc, vs string, ic, is, ks, cinit, sreply, k []byte) []byte {
	var b []byte
	b = appendString(b, []byte(vc))
	b = appendString(b, []byte(vs))
	b = appendString(b, ic)
	b = appendString(b, is)
	b = appendString(b, ks)
	b = appendString(b, cinit)
	b = appendString(b, sreply)
	if m.hybrid() {
		b = appendString(b, k)
	} else {
		b = appendMpint(b, k)
	}
	h := m.hash()
	h.Write(b)
	return h.Sum(nil)
}
