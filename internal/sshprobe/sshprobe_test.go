package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// kexPayload builds a KEXINIT payload with the eight name-lists the parser reads
// (kex, host keys, enc c2s/s2c, mac c2s/s2c, comp c2s/s2c) plus two empty
// language lists, as on the wire.
func kexPayload(kex, hostKeys []string) []byte {
	var b bytes.Buffer
	b.WriteByte(msgKexInit)
	b.Write(make([]byte, 16)) // cookie
	put := func(l []string) {
		s := strings.Join(l, ",")
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		b.Write(n[:])
		b.WriteString(s)
	}
	put(kex)
	put(hostKeys)
	for i := 0; i < 6; i++ {
		put([]string{"x"})
	}
	put(nil)
	put(nil)
	b.WriteByte(0)
	b.Write(make([]byte, 4))
	return b.Bytes()
}

// packet wraps a payload in an unencrypted SSH binary packet.
func packet(payload []byte) []byte {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	var b bytes.Buffer
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(1+len(payload)+pad))
	b.Write(n[:])
	b.WriteByte(byte(pad))
	b.Write(payload)
	b.Write(make([]byte, pad))
	return b.Bytes()
}

// fakeServer sends banner, then raw, to the first client.
func fakeServer(t *testing.T, banner string, raw []byte) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(banner))
		_, _ = bufio.NewReader(c).ReadString('\n') // client banner
		_, _ = c.Write(raw)
		time.Sleep(100 * time.Millisecond)
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func probe(t *testing.T, port int) *check.Report {
	t.Helper()
	return Probe(context.Background(), Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}})
}

func TestParseKexInit(t *testing.T) {
	ki, err := ParseKexInit(kexPayload([]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"ssh-ed25519"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(ki.Kex) != 2 || ki.Kex[0] != "mlkem768x25519-sha256" || ki.HostKeys[0] != "ssh-ed25519" {
		t.Fatalf("parsed %+v", ki)
	}
}

func TestParseKexInitRejectsGarbage(t *testing.T) {
	good := kexPayload([]string{"a"}, []string{"b"})
	for _, in := range [][]byte{nil, {msgKexInit}, good[:30], good[:len(good)/2], append([]byte{99}, good[1:]...)} {
		if _, err := ParseKexInit(in); err == nil {
			t.Errorf("expected error for %d-byte input", len(in))
		}
	}
	// a length field pointing past the buffer must not panic or allocate
	bad := append([]byte{msgKexInit}, make([]byte, 16)...)
	bad = append(bad, 0xff, 0xff, 0xff, 0xff)
	if _, err := ParseKexInit(bad); err == nil {
		t.Error("oversized name-list length accepted")
	}
}

func TestClassifiers(t *testing.T) {
	for n, want := range map[string]bool{
		"mlkem768x25519-sha256":              true,
		"sntrup761x25519-sha512@openssh.com": true,
		"mlkem1024nistp384-sha384":           true,
		"curve25519-sha256":                  false,
		"diffie-hellman-group14-sha256":      false,
		"ext-info-s":                         false,
	} {
		if IsPQKex(n) != want {
			t.Errorf("IsPQKex(%q) != %v", n, want)
		}
	}
	if !IsPQHostKey("ssh-mldsa44-ed25519") || IsPQHostKey("ssh-ed25519") {
		t.Error("IsPQHostKey wrong")
	}
	if !IsExperimentalPQHostKey("ssh-mldsa44-ed25519@openssh.com") || IsExperimentalPQHostKey("ssh-mldsa44-ed25519") {
		t.Error("IsExperimentalPQHostKey wrong")
	}
}

func analyze(banner string, kex, hk []string) *check.Report {
	rep := check.New("ssh", "t:22")
	Analyze(rep, banner, &KexInit{Kex: kex, HostKeys: hk})
	return rep
}

func TestAnalyzePQFirst(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_10.0", []string{"mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"}, []string{"ssh-ed25519"})
	if r.Posture != check.PosturePQ || r.Find("SSH-KEX-PQ").Status != check.Pass || r.Find("SSH-KEX-PQ-FIRST").Status != check.Pass {
		t.Fatalf("%+v", r)
	}
}

// The server's list order does not pick the algorithm, the client's does
// (RFC 4253 section 7.1): a server that lists a classical method first still
// gives a stock client the hybrid. An earlier version of this check called
// that partial; the order is now informational only.
func TestAnalyzeServerOrderDoesNotDecideOutcome(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_9.6", []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"}, nil)
	if r.Posture != check.PosturePQ || r.Find("SSH-KEX-PQ-FIRST").Status != check.Info {
		t.Fatalf("%+v", r)
	}
	if o := r.Find("SSH-CLIENT-OUTCOMES"); o == nil || o.Status != check.Pass ||
		!strings.Contains(o.Detail, "OpenSSH 10.0+ default -> sntrup761x25519-sha512@openssh.com (PQ)") {
		t.Fatalf("%+v", o)
	}
}

func TestAnalyzeNoPQIsClassicalWithFix(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_8.2", []string{"curve25519-sha256", "ext-info-s"}, nil)
	if r.Posture != check.PostureClassical {
		t.Fatalf("posture %s", r.Posture)
	}
	if res := r.Find("SSH-KEX-PQ"); res.Status != check.Fail || res.Fix == "" {
		t.Fatalf("%+v", res)
	}
	if r.Find("SSH-VERSION") == nil || r.Find("SSH-VERSION").Status != check.Fail {
		t.Fatal("old OpenSSH should be flagged")
	}
}

func TestAnalyzeHostKeyNames(t *testing.T) {
	kex := []string{"mlkem768x25519-sha256"}
	if r := analyze("SSH-2.0-x", kex, []string{"ssh-mldsa44-ed25519"}); r.Find("SSH-HOSTKEY-PQ").Status != check.Pass {
		t.Fatal("new name should pass")
	}
	if r := analyze("SSH-2.0-x", kex, []string{"ssh-mldsa44-ed25519@openssh.com"}); r.Find("SSH-HOSTKEY-PQ").Status != check.Warn {
		t.Fatal("experimental name should warn")
	}
	if r := analyze("SSH-2.0-x", kex, []string{"ssh-ed25519"}); r.Find("SSH-HOSTKEY-PQ").Status != check.Info {
		t.Fatal("no PQ host key is informational only")
	}
}

func TestProbeAgainstFakeServer(t *testing.T) {
	payload := kexPayload([]string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, []string{"ssh-ed25519"})
	r := probe(t, fakeServer(t, "SSH-2.0-OpenSSH_9.6\r\n", packet(payload)))
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s: %+v", r.Posture, r.Results)
	}
	if b := r.Find("SSH-BANNER"); b == nil || !strings.Contains(b.Detail, "OpenSSH_9.6") {
		t.Fatalf("banner result %+v", b)
	}
}

func TestProbeSkipsPreBannerTextAndIgnoreMessages(t *testing.T) {
	ignore := packet([]byte{2, 0, 0, 0, 0}) // SSH_MSG_IGNORE with empty string
	raw := append(ignore, packet(kexPayload([]string{"mlkem768x25519-sha256"}, nil))...)
	r := probe(t, fakeServer(t, "welcome to the box\r\nSSH-2.0-OpenSSH_10.1\r\n", raw))
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s: %+v", r.Posture, r.Results)
	}
}

func TestProbeNotSSHIsUnknown(t *testing.T) {
	r := probe(t, fakeServer(t, "HTTP/1.1 400 Bad Request\r\n\r\n", nil))
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture %s", r.Posture)
	}
	res := r.Find("SSH-KEX-PQ")
	if res == nil || res.Status != check.Unknown || res.Raw == "" {
		t.Fatalf("%+v", res)
	}
}

func TestProbeImplausiblePacketLengthIsUnknown(t *testing.T) {
	r := probe(t, fakeServer(t, "SSH-2.0-x\r\n", []byte{0xff, 0xff, 0xff, 0xff, 1, 2, 3}))
	if r.Posture != check.PostureUnknown || r.Find("SSH-KEX-PQ").Status != check.Unknown {
		t.Fatalf("%+v", r)
	}
}

func TestProbeUnreachableIsUnknown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if r := probe(t, port); r.Posture != check.PostureUnknown {
		t.Fatalf("posture %s", r.Posture)
	}
}

// RFC 4253 section 6: at least four bytes of random padding.
func TestReadPacketRejectsShortPadding(t *testing.T) {
	payload := []byte{20, 1, 2, 3}
	var b bytes.Buffer
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(1+len(payload)+3))
	b.Write(n[:])
	b.WriteByte(3)
	b.Write(payload)
	b.Write(make([]byte, 3))
	if _, err := readPacket(bufio.NewReader(&b)); err == nil || !strings.Contains(err.Error(), "padding") {
		t.Fatalf("3 bytes of padding accepted: %v", err)
	}
	if p, err := readPacket(bufio.NewReader(bytes.NewReader(packet(payload)))); err != nil || !bytes.Equal(p, payload) {
		t.Fatalf("%x %v", p, err)
	}
}
