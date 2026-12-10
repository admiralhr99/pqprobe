package sshprobe

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// A minimal in-process SSH server that answers the hybrid and curve25519 key
// exchanges. The math and the exchange hash are written separately from the
// client's (refExchangeHash below), so a mistake that only shows up when the
// two sides disagree is caught here; compatibility with a real implementation
// is the job of the OpenSSH oracle test.

type behaviour int

const (
	behaveOK            behaviour = iota
	behaveDisconnect              // SSH_MSG_DISCONNECT after the client init
	behaveClose                   // close the connection after the client init
	behaveSilent                  // read the init and never answer
	behaveBadSig                  // flip a bit in the signature
	behaveShortReply              // drop the last byte of the server value
	behaveCompressed              // send NIST points in compressed form
	behaveGarbage                 // a reply that is not three strings
	behaveNoisy                   // SSH_MSG_IGNORE and SSH_MSG_DEBUG in front of a good reply
	behaveUnimplemented           // SSH_MSG_UNIMPLEMENTED instead of a reply
)

type testHostKey struct {
	algs []string                          // signature algorithms the key can produce
	blob []byte                            // host key blob
	sign func(alg string, h []byte) []byte // signature blob for the exchange hash
}

func ss(b []byte) []byte { return appendString(nil, b) }

func newEd25519HostKey(t *testing.T) *testHostKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testHostKey{
		algs: []string{"ssh-ed25519"},
		blob: append(ss([]byte("ssh-ed25519")), ss(pub)...),
		sign: func(_ string, h []byte) []byte {
			return append(ss([]byte("ssh-ed25519")), ss(ed25519.Sign(priv, h))...)
		},
	}
}

func newECDSAHostKey(t *testing.T, curve elliptic.Curve, name string) *testHostKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	q, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	alg := "ecdsa-sha2-" + name
	var newHash = sha256.New
	switch name {
	case "nistp384":
		newHash = sha512.New384
	case "nistp521":
		newHash = sha512.New
	}
	return &testHostKey{
		algs: []string{alg},
		blob: append(append(ss([]byte(alg)), ss([]byte(name))...), ss(q)...),
		sign: func(_ string, h []byte) []byte {
			d := newHash()
			d.Write(h)
			der, err := ecdsa.SignASN1(rand.Reader, priv, d.Sum(nil))
			if err != nil {
				t.Error(err)
			}
			var rs struct{ R, S *big.Int }
			if _, err := asn1.Unmarshal(der, &rs); err != nil {
				t.Error(err)
			}
			data := appendMpint(nil, rs.R.Bytes())
			data = appendMpint(data, rs.S.Bytes())
			return append(ss([]byte(alg)), ss(data)...)
		},
	}
}

func newRSAHostKey(t *testing.T, algs ...string) *testHostKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blob := ss([]byte("ssh-rsa"))
	blob = appendMpint(blob, big.NewInt(int64(priv.E)).Bytes())
	blob = appendMpint(blob, priv.N.Bytes())
	return &testHostKey{
		algs: algs,
		blob: blob,
		sign: func(alg string, h []byte) []byte {
			var id crypto.Hash = crypto.SHA256
			d := sha256.New()
			if alg == "rsa-sha2-512" {
				id, d = crypto.SHA512, sha512.New()
			}
			d.Write(h)
			sig, err := rsa.SignPKCS1v15(rand.Reader, priv, id, d.Sum(nil))
			if err != nil {
				t.Error(err)
			}
			return append(ss([]byte(alg)), ss(sig)...)
		},
	}
}

// newUnverifiableHostKey stands in for a key type pqprobe cannot verify.
func newUnverifiableHostKey(alg string) *testHostKey {
	return &testHostKey{
		algs: []string{alg},
		blob: append(ss([]byte(alg)), ss(make([]byte, 64))...),
		sign: func(string, []byte) []byte { return append(ss([]byte(alg)), ss(make([]byte, 96))...) },
	}
}

type testSSH struct {
	banner   string
	kex      []string
	hostKeys []*testHostKey
	behave   map[string]behaviour // by method; default behaveOK
	dropN    int                  // close the first N connections before sending anything

	mu    sync.Mutex
	conns int
	seen  map[string]int // methods the clients offered, counted
}

func (s *testSSH) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *testSSH) offered(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[method]
}

func startTestSSH(t *testing.T, s *testSSH) int {
	t.Helper()
	if s.banner == "" {
		s.banner = "SSH-2.0-OpenSSH_10.0 testserver"
	}
	s.seen = map[string]int{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			drop := s.conns <= s.dropN
			s.mu.Unlock()
			if drop {
				c.Close()
				continue
			}
			go s.serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func (s *testSSH) hostAlgs() []string {
	var out []string
	for _, k := range s.hostKeys {
		out = append(out, k.algs...)
	}
	return out
}

func (s *testSSH) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	_, _ = io.WriteString(c, s.banner+"\r\n")
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	vc, vs := strings.TrimRight(line, "\r\n"), s.banner

	is, _ := marshalKexInit(&KexInit{Kex: s.kex, HostKeys: s.hostAlgs(),
		EncC2S: []string{"aes128-ctr"}, EncS2C: []string{"aes128-ctr"},
		MacC2S: []string{"hmac-sha2-256"}, MacS2C: []string{"hmac-sha2-256"},
		CompC2S: []string{"none"}, CompS2C: []string{"none"}})
	if writePacket(c, is) != nil {
		return
	}
	ic, err := readPacket(r)
	if err != nil {
		return
	}
	cki, err := ParseKexInit(ic)
	if err != nil || len(cki.Kex) == 0 {
		return
	}
	method := cki.Kex[0]
	s.mu.Lock()
	s.seen[method]++
	s.mu.Unlock()
	initPkt, err := readPacket(r)
	if err != nil || len(initPkt) == 0 || initPkt[0] != msgKexClientInit {
		return
	}
	w := wire{b: initPkt[1:]}
	cinit := w.string()
	if w.err != nil {
		return
	}

	var m kexMethod
	if hm, ok := hybridByName(method); ok {
		m = hm
	} else if method == "curve25519-sha256" {
		m = controlMethods[0]
	} else {
		_ = writePacket(c, disconnectPayload(3, "no matching key exchange method"))
		return
	}
	var hk *testHostKey
	var alg string
pick:
	for _, a := range cki.HostKeys {
		for _, k := range s.hostKeys {
			for _, ka := range k.algs {
				if a == ka {
					hk, alg = k, a
					break pick
				}
			}
		}
	}
	if hk == nil {
		_ = writePacket(c, disconnectPayload(3, "no matching host key type found"))
		return
	}

	b := s.behave[method]
	switch b {
	case behaveDisconnect:
		_ = writePacket(c, disconnectPayload(3, "key exchange refused \x1b[31mby test"))
		return
	case behaveClose:
		return
	case behaveSilent:
		_, _ = io.Copy(io.Discard, r)
		return
	case behaveGarbage:
		_ = writePacket(c, []byte{msgKexServerReply, 0, 0, 0, 9, 1})
		return
	case behaveUnimplemented:
		_ = writePacket(c, []byte{msgUnimplemented, 0, 0, 0, 2})
		return
	case behaveNoisy:
		_ = writePacket(c, []byte{msgIgnore, 0, 0, 0, 0})
		_ = writePacket(c, []byte{msgDebug, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	}

	sreply, k, err := serverMath(m, cinit, b == behaveCompressed)
	if err != nil {
		return
	}
	if b == behaveShortReply {
		sreply = sreply[:len(sreply)-1]
	}
	h := refExchangeHash(m, vc, vs, ic, is, hk.blob, cinit, sreply, k)
	sig := hk.sign(alg, h)
	if b == behaveBadSig {
		sig[len(sig)-1] ^= 1
	}
	reply := []byte{msgKexServerReply}
	reply = append(reply, ss(hk.blob)...)
	reply = append(reply, ss(sreply)...)
	reply = append(reply, ss(sig)...)
	_ = writePacket(c, reply)
	time.Sleep(50 * time.Millisecond) // let the client read before the close
}

func disconnectPayload(code uint32, text string) []byte {
	p := []byte{msgDisconnect}
	p = binary.BigEndian.AppendUint32(p, code)
	p = append(p, ss([]byte(text))...)
	return append(p, ss(nil)...)
}

// serverMath is the server side of the exchange: encapsulate to the client's
// ML-KEM key, agree on the classical value, and combine.
func serverMath(m kexMethod, cinit []byte, compressed bool) (sreply, k []byte, err error) {
	clPub := cinit
	var kpq, ct []byte
	switch m.pq {
	case pqMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(cinit[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, nil, err
		}
		kpq, ct = ek.Encapsulate()
		clPub = cinit[mlkem.EncapsulationKeySize768:]
	case pqMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(cinit[:mlkem.EncapsulationKeySize1024])
		if err != nil {
			return nil, nil, err
		}
		kpq, ct = ek.Encapsulate()
		clPub = cinit[mlkem.EncapsulationKeySize1024:]
	case pqSNTRUP761:
		ct, kpq, err = sntrup761Encapsulate(cinit[:sntrup761PublicKeySize])
		if err != nil {
			return nil, nil, err
		}
		clPub = cinit[sntrup761PublicKeySize:]
	}
	curve := m.curve.ecdh()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	peer, err := curve.NewPublicKey(clPub)
	if err != nil {
		return nil, nil, err
	}
	kcl, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	if compressed && m.curve != curveX25519 {
		size := (len(pub) - 1) / 2
		x := new(big.Int).SetBytes(pub[1 : 1+size])
		y := new(big.Int).SetBytes(pub[1+size:])
		pub = elliptic.MarshalCompressed(m.curve.elliptic(), x, y)
	}
	if m.pq == pqNone {
		return pub, kcl, nil
	}
	h := m.hash()
	h.Write(kpq)
	h.Write(kcl)
	return append(ct, pub...), h.Sum(nil), nil
}

// refExchangeHash is written from the RFC text without the client's helpers.
func refExchangeHash(m kexMethod, vc, vs string, ic, is, ks, cinit, sreply, k []byte) []byte {
	var buf []byte
	for _, f := range [][]byte{[]byte(vc), []byte(vs), ic, is, ks, cinit, sreply} {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(f)))
		buf = append(buf, f...)
	}
	if m.pq != pqNone { // hybrid: K is a string
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(k)))
		buf = append(buf, k...)
	} else { // classical: K is an mpint
		v := new(big.Int).SetBytes(k).Bytes()
		if len(v) > 0 && v[0]&0x80 != 0 {
			v = append([]byte{0}, v...)
		}
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(v)))
		buf = append(buf, v...)
	}
	h := m.hash()
	h.Write(buf)
	return h.Sum(nil)
}
