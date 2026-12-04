package sshprobe

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func TestMpintVectors(t *testing.T) {
	// RFC 4251 section 5 examples plus leading-zero stripping.
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{nil, "00000000"},
		{[]byte{0, 0}, "00000000"},
		{[]byte{0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7}, "0000000809a378f9b2e332a7"},
		{[]byte{0x80}, "000000020080"},
		{[]byte{0xff}, "0000000200ff"},
		{[]byte{0, 0, 0x7f}, "000000017f"},
	} {
		if got := hex.EncodeToString(appendMpint(nil, c.in)); got != c.want {
			t.Errorf("appendMpint(%x) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestWireRoundTripAndErrors(t *testing.T) {
	b := appendString(nil, []byte("abc"))
	b = appendMpint(b, []byte{0x80, 1})
	b = appendUint32(b, 7)
	w := wire{b: b}
	if s := w.string(); string(s) != "abc" {
		t.Fatalf("string %q", s)
	}
	if n := w.mpint(); n == nil || n.Int64() != 0x8001 {
		t.Fatalf("mpint %v", n)
	}
	if w.uint32() != 7 || !w.done() {
		t.Fatalf("tail: err %v rest %d", w.err, len(w.b))
	}
	w.byte() // past the end
	if w.err == nil || w.done() {
		t.Fatal("reading past the end must set the error")
	}

	for name, in := range map[string][]byte{
		"length past end":  {0, 0, 0, 9, 1, 2},
		"huge length":      {0xff, 0xff, 0xff, 0xff, 1},
		"truncated length": {0, 0},
	} {
		w := wire{b: in}
		if w.string(); w.err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	neg := wire{b: appendString(nil, []byte{0xff, 0x01})}
	if neg.mpint(); neg.err == nil {
		t.Error("a negative mpint must be rejected")
	}
	if w := (wire{b: []byte{1, 2}}); w.string() != nil || w.done() {
		t.Error("sticky error must survive")
	}
}

func TestPacketRoundTrip(t *testing.T) {
	for n := 0; n < 48; n++ {
		payload := bytes.Repeat([]byte{0xab}, n)
		if n > 0 {
			payload[0] = 99
		}
		var buf bytes.Buffer
		if err := writePacket(&buf, payload); err != nil {
			t.Fatal(err)
		}
		if buf.Len()%8 != 0 {
			t.Fatalf("payload %d: packet is %d bytes, not a multiple of 8", n, buf.Len())
		}
		if pad := int(buf.Bytes()[4]); pad < 4 {
			t.Fatalf("payload %d: padding %d < 4", n, pad)
		}
		got, err := readPacket(bufio.NewReader(&buf))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("payload %d: got %x err %v", n, got, err)
		}
	}
}

func TestMarshalKexInitRoundTrip(t *testing.T) {
	in := &KexInit{
		Kex: []string{"mlkem768x25519-sha256"}, HostKeys: []string{"ssh-ed25519", "rsa-sha2-512"},
		EncC2S: []string{"chacha20-poly1305@openssh.com"}, EncS2C: []string{"aes256-ctr", "aes128-ctr"},
		MacC2S: []string{"hmac-sha2-256"}, MacS2C: []string{"hmac-sha2-512"},
		CompC2S: []string{"none"}, CompS2C: []string{"none", "zlib@openssh.com"},
	}
	p, err := marshalKexInit(in)
	if err != nil {
		t.Fatal(err)
	}
	if p[0] != msgKexInit {
		t.Fatalf("type %d", p[0])
	}
	out, err := ParseKexInit(p)
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip: %+v err %v", out, err)
	}
	p2, _ := marshalKexInit(in)
	if bytes.Equal(p, p2) {
		t.Fatal("the cookie must be random")
	}
	// trailer: first_kex_packet_follows false, reserved zero
	if tail := p[len(p)-5:]; !bytes.Equal(tail, []byte{0, 0, 0, 0, 0}) {
		t.Fatalf("trailer %x", tail)
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"SSH-2.0-OpenSSH_10.0": "SSH-2.0-OpenSSH_10.0",
		"a\x1b[2Jb":            "a?[2Jb",
		"x\x07y\x00z":          "x?y?z",
		"bidi \u202e override": "bidi ? override",
		"zero\u200bwidth":      "zero?width",
		"c1 \u009b control":    "c1 ? control",
		"unicode café stays":   "unicode café stays",
		"bad \xff utf8":        "bad ? utf8",
	} {
		if got := cleanText(in); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
	long := cleanText(strings.Repeat("a", 1000))
	if len(long) != 243 || !strings.HasSuffix(long, "...") {
		t.Errorf("long text not capped: %d bytes", len(long))
	}
}
