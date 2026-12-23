package openvpn

import (
	"crypto/sha1" //nolint:gosec // tls-auth's default HMAC digest; SHA-1 is OpenVPN's choice, not pqprobe's
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// staticKey is OpenVPN's "Static key V1" file: two keys of 64 bytes of cipher
// key and 64 bytes of HMAC key each (struct key2 in OpenVPN's crypto.h).
type staticKey [256]byte

func (k *staticKey) cipher(i int) []byte { return k[i*128 : i*128+64] }
func (k *staticKey) hmac(i int) []byte   { return k[i*128+64 : i*128+128] }

const (
	staticBegin = "-----BEGIN OpenVPN Static key V1-----"
	staticEnd   = "-----END OpenVPN Static key V1-----"
	v2Begin     = "-----BEGIN OpenVPN tls-crypt-v2 client key-----"
	v2End       = "-----END OpenVPN tls-crypt-v2 client key-----"
	v2ServerTag = "-----BEGIN OpenVPN tls-crypt-v2 server key-----"
)

// between returns the lines between begin and end.
func between(s, begin, end string) (string, error) {
	i := strings.Index(s, begin)
	if i < 0 {
		return "", fmt.Errorf("no %q line", begin)
	}
	rest := s[i+len(begin):]
	j := strings.Index(rest, end)
	if j < 0 {
		return "", fmt.Errorf("no %q line", end)
	}
	return rest[:j], nil
}

// parseStaticKey reads a Static key V1 file (hex, 2048 bits).
func parseStaticKey(s string) (*staticKey, error) {
	body, err := between(s, staticBegin, staticEnd)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, errors.New("static key is not hex")
	}
	if len(raw) != 256 {
		return nil, fmt.Errorf("static key has %d bytes, want 256", len(raw))
	}
	var k staticKey
	copy(k[:], raw)
	return &k, nil
}

// v2ClientKey is a tls-crypt-v2 client key: the client's own tls-crypt key
// Kc, then the wrapped key WKc, which the client sends to the server with its
// first packet so the server can recover Kc.
type v2ClientKey struct {
	kc  staticKey
	wkc []byte
}

// parseV2ClientKey reads a tls-crypt-v2 client key file (base64).
func parseV2ClientKey(s string) (*v2ClientKey, error) {
	if strings.Contains(s, v2ServerTag) {
		return nil, errors.New("this is the tls-crypt-v2 server key, not a client key")
	}
	body, err := between(s, v2Begin, v2End)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, errors.New("tls-crypt-v2 client key is not base64")
	}
	// WKc ends with its own length, which covers the whole WKc.
	if len(raw) < 256+2+32 {
		return nil, fmt.Errorf("tls-crypt-v2 client key has %d bytes, too short", len(raw))
	}
	var k v2ClientKey
	copy(k.kc[:], raw[:256])
	k.wkc = append([]byte(nil), raw[256:]...)
	if n := int(k.wkc[len(k.wkc)-2])<<8 | int(k.wkc[len(k.wkc)-1]); n != len(k.wkc) {
		return nil, fmt.Errorf("tls-crypt-v2 wrapped key says %d bytes but has %d", n, len(k.wkc))
	}
	return &k, nil
}

// Wrap is the control-channel protection a client profile asks for. The zero
// value is none: plain control packets, which only servers without tls-auth or
// tls-crypt answer.
type Wrap struct {
	Mode string // "", "tls-auth", "tls-crypt" or "tls-crypt-v2"
	// tls-auth: the HMAC keys for sending and receiving and the digest.
	authOut, authIn []byte
	digest          func() hash.Hash
	// tls-crypt and tls-crypt-v2: AES-256-CTR and HMAC-SHA256 keys.
	encOut, macOut, encIn, macIn []byte
	wkc                          []byte // tls-crypt-v2 only
}

// digests are the --auth values tls-auth can use, by OpenSSL name.
var digests = map[string]func() hash.Hash{
	"SHA1": sha1.New, "SHA224": sha256.New224, "SHA256": sha256.New,
	"SHA384": sha512.New384, "SHA512": sha512.New,
}

// direction returns the keys a client with key-direction d uses: OpenVPN's
// KEY_DIRECTION_NORMAL (0) sends with key 0 and receives with key 1,
// INVERSE (1) the other way round, and bidirectional (no direction) uses key 0
// both ways.
func direction(d string) (out, in int, err error) {
	switch d {
	case "":
		return 0, 0, nil
	case "0":
		return 0, 1, nil
	case "1":
		return 1, 0, nil
	}
	return 0, 0, fmt.Errorf("key direction %q is not 0 or 1", d)
}

// ClientWrap builds the control-channel protection of a client profile from
// its tls-crypt-v2, tls-crypt or tls-auth option. A profile with none of them
// gives the zero Wrap.
func (p *Profile) ClientWrap() (Wrap, error) {
	if s, ok, err := p.File("tls-crypt-v2"); ok {
		if err != nil {
			return Wrap{}, fmt.Errorf("tls-crypt-v2: %w", err)
		}
		k, err := parseV2ClientKey(s)
		if err != nil {
			return Wrap{}, fmt.Errorf("tls-crypt-v2: %w", err)
		}
		w := cryptWrap(&k.kc)
		w.Mode, w.wkc = "tls-crypt-v2", k.wkc
		return w, nil
	}
	if s, ok, err := p.File("tls-crypt"); ok {
		if err != nil {
			return Wrap{}, fmt.Errorf("tls-crypt: %w", err)
		}
		k, err := parseStaticKey(s)
		if err != nil {
			return Wrap{}, fmt.Errorf("tls-crypt: %w", err)
		}
		return cryptWrap(k), nil
	}
	s, ok, err := p.File("tls-auth")
	if !ok {
		return Wrap{}, nil
	}
	if err != nil {
		return Wrap{}, fmt.Errorf("tls-auth: %w", err)
	}
	k, err := parseStaticKey(s)
	if err != nil {
		return Wrap{}, fmt.Errorf("tls-auth: %w", err)
	}
	dir := ""
	if d := p.Last("tls-auth"); d != nil && len(d.Args) > 1 {
		dir = d.Args[1]
	}
	if d := p.Last("key-direction"); d != nil && len(d.Args) > 0 {
		dir = d.Args[0]
	}
	o, i, err := direction(dir)
	if err != nil {
		return Wrap{}, fmt.Errorf("tls-auth: %w", err)
	}
	name := "SHA1"
	if d := p.Last("auth"); d != nil && len(d.Args) > 0 {
		name = strings.ToUpper(strings.ReplaceAll(d.Args[0], "-", ""))
	}
	h, ok := digests[name]
	if !ok {
		return Wrap{}, fmt.Errorf("tls-auth: digest %s is not supported here", strconv.Quote(name))
	}
	size := h().Size()
	return Wrap{Mode: "tls-auth", authOut: k.hmac(o)[:size], authIn: k.hmac(i)[:size], digest: h}, nil
}

// cryptWrap is tls-crypt seen from the client: OpenVPN's server uses
// KEY_DIRECTION_NORMAL and the client KEY_DIRECTION_INVERSE, so the client
// sends with key 1 and receives with key 0. AES-256-CTR takes the first 32
// bytes of the cipher key and HMAC-SHA256 the first 32 of the HMAC key.
func cryptWrap(k *staticKey) Wrap {
	return Wrap{Mode: "tls-crypt",
		encOut: k.cipher(1)[:32], macOut: k.hmac(1)[:32],
		encIn: k.cipher(0)[:32], macIn: k.hmac(0)[:32]}
}
