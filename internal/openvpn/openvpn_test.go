package openvpn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func testStaticKey() (string, *staticKey) {
	var k staticKey
	for i := range k {
		k[i] = byte(i * 7)
	}
	h := hex.EncodeToString(k[:])
	var lines []string
	for i := 0; i < len(h); i += 32 {
		lines = append(lines, h[i:i+32])
	}
	return staticBegin + "\n" + strings.Join(lines, "\n") + "\n" + staticEnd + "\n", &k
}

func TestParseProfile(t *testing.T) {
	key, _ := testStaticKey()
	src := "# comment\nclient\n; another\nremote vpn.example.com 1194 udp\nremote 192.0.2.7 443 tcp-client\n" +
		"proto udp\ntls-groups \"X25519MLKEM768:X25519\" # trailing\n<tls-crypt>\n" + key + "</tls-crypt>\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n"
	p, err := ParseProfile(strings.NewReader(src), "x/client.ovpn")
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsClient() || p.Last("tls-groups").Args[0] != "X25519MLKEM768:X25519" || len(p.Last("tls-groups").Args) != 1 {
		t.Fatalf("%+v", p.Directives)
	}
	rs := p.Remotes()
	if len(rs) != 2 || rs[0] != (Remote{"vpn.example.com", 1194, "udp", 4}) || rs[1].Proto != "tcp" || rs[1].Port != 443 {
		t.Fatalf("remotes %+v", rs)
	}
	if _, ok := p.Inline["tls-crypt"]; !ok {
		t.Fatal("inline block lost")
	}
	if _, err := ParseProfile(strings.NewReader("<ca>\nxx\n"), ""); err == nil {
		t.Fatal("unclosed block accepted")
	}
	if _, err := ParseProfile(strings.NewReader("remote \"x\n"), ""); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}

// serverSide mirrors a client Wrap: what the client sends with, the server
// receives with, so sealing as the server and opening as the client tests
// both directions of the key layout.
func serverSide(w Wrap) Wrap {
	s := w
	s.authOut, s.authIn = w.authIn, w.authOut
	s.encOut, s.encIn = w.encIn, w.encOut
	s.macOut, s.macIn = w.macIn, w.macOut
	return s
}

func TestWrapsRoundTrip(t *testing.T) {
	key, k := testStaticKey()
	var v2 bytes.Buffer
	wkc := append(bytes.Repeat([]byte{0xab}, 40), 0, 42)
	v2.WriteString(v2Begin + "\n" + base64.StdEncoding.EncodeToString(append(k[:], wkc...)) + "\n" + v2End + "\n")
	for _, c := range []struct{ name, conf, inline string }{
		{"none", "", ""},
		{"tls-auth dir 1 sha256", "auth SHA256\nkey-direction 1\ntls-auth [inline]\n", "<tls-auth>\n" + key + "</tls-auth>\n"},
		{"tls-auth bidirectional", "tls-auth [inline]\n", "<tls-auth>\n" + key + "</tls-auth>\n"},
		{"tls-crypt", "", "<tls-crypt>\n" + key + "</tls-crypt>\n"},
		{"tls-crypt-v2", "", "<tls-crypt-v2>\n" + v2.String() + "</tls-crypt-v2>\n"},
	} {
		p, err := ParseProfile(strings.NewReader("client\n"+c.conf+c.inline), "")
		if err != nil {
			t.Fatal(err)
		}
		w, err := p.ClientWrap()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		pk := &packet{op: opControlV1, session: [8]byte{1, 2, 3}, acks: []uint32{0, 7}, remote: [8]byte{9}, id: 5, payload: []byte("tls bytes")}
		srv := serverSide(w)
		wire := srv.seal(pk, [replayLen]byte{0, 0, 0, 1, 0, 0, 0, 2})
		got, err := w.open(wire)
		if err != nil {
			t.Fatalf("%s: open: %v", c.name, err)
		}
		if got.id != 5 || string(got.payload) != "tls bytes" || len(got.acks) != 2 || got.acks[1] != 7 || got.remote != pk.remote {
			t.Fatalf("%s: %+v", c.name, got)
		}
		if w.Mode != "" {
			wire[len(wire)-1] ^= 1
			if _, err := w.open(wire); err == nil {
				t.Fatalf("%s: tampered packet accepted", c.name)
			}
			// The client's own packet must not open with the client's receive key
			// unless the wrap is bidirectional.
			if _, err := w.open(w.seal(pk, [replayLen]byte{})); err == nil && c.name != "tls-auth bidirectional" {
				t.Fatalf("%s: send and receive keys are the same", c.name)
			}
		}
		if c.name == "tls-crypt-v2" {
			reset := w.seal(&packet{op: opHardResetClientV3, session: [8]byte{4}}, [replayLen]byte{})
			if !bytes.HasSuffix(reset, wkc) {
				t.Fatal("V3 reset lacks the wrapped client key")
			}
		}
	}
	// tls-auth uses the second 64 bytes of key 1 for sending with direction 1.
	p, _ := ParseProfile(strings.NewReader("tls-auth [inline] 1\nauth sha256\n<tls-auth>\n"+key+"</tls-auth>\n"), "")
	w, err := p.ClientWrap()
	if err != nil || !bytes.Equal(w.authOut, k[128+64:128+64+sha256.Size]) || !bytes.Equal(w.authIn, k[64:64+sha256.Size]) {
		t.Fatalf("tls-auth key layout: %v", err)
	}
	// tls-crypt from the client: send with key 1, receive with key 0 (the
	// server uses KEY_DIRECTION_NORMAL), AES-256 and HMAC-SHA256 key halves.
	p, _ = ParseProfile(strings.NewReader("<tls-crypt>\n"+key+"</tls-crypt>\n"), "")
	if w, err = p.ClientWrap(); err != nil || !bytes.Equal(w.encOut, k[128:128+32]) || !bytes.Equal(w.macOut, k[192:192+32]) ||
		!bytes.Equal(w.encIn, k[0:32]) || !bytes.Equal(w.macIn, k[64:64+32]) {
		t.Fatalf("tls-crypt key layout: %v", err)
	}
	if _, err := (&Profile{Inline: map[string]string{"tls-crypt-v2": "-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"}}).ClientWrap(); err == nil {
		t.Fatal("server key accepted as client key")
	}
}

func audit(t *testing.T, src string, mode fs.FileMode) *check.Report {
	t.Helper()
	p, err := ParseProfile(strings.NewReader(src), "/x/c.ovpn")
	if err != nil {
		t.Fatal(err)
	}
	return AnalyzeConf("/x/c.ovpn", p, mode, mode != 0)
}

func TestAudit(t *testing.T) {
	key, _ := testStaticKey()
	for _, c := range []struct {
		name, src string
		posture   check.Posture
		want      map[string]check.Status
	}{
		{"default groups", "client\nremote a\n", check.PostureUnknown,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Info, "OVPN-TLS-VERSION": check.Info, "OVPN-TLS-WRAP": check.Info, "OVPN-DATA-CIPHERS": check.Pass}},
		{"hybrid first", "client\ntls-groups X25519MLKEM768:X25519\ntls-version-min 1.3\n", check.PosturePQ,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Pass, "OVPN-TLS-VERSION": check.Pass}},
		{"hybrid late", "client\ntls-groups X25519:x25519mlkem768\n", check.PosturePartial,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Warn}},
		{"classical groups", "client\ntls-groups X25519:secp256r1\n", check.PostureClassical,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Fail}},
		{"classical behind tls-crypt", "client\ntls-groups X25519\n<tls-crypt>\n" + key + "</tls-crypt>\n", check.PosturePartial,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Fail, "OVPN-CONF-PERMS": check.Fail}},
		{"removed from DEFAULT", "client\ntls-groups DEFAULT:-X25519MLKEM768\n", check.PostureClassical,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Fail}},
		{"DEFAULT kept", "client\ntls-groups DEFAULT:?brainpoolP256r1\n", check.PostureUnknown,
			map[string]check.Status{"OVPN-TLS-GROUPS": check.Info}},
		{"TLS 1.2 cap", "client\ntls-groups X25519MLKEM768\ntls-version-max 1.2\n", check.PostureClassical,
			map[string]check.Status{"OVPN-TLS-VERSION": check.Fail}},
		{"legacy ciphers", "client\ndata-ciphers AES-256-GCM:BF-CBC\nauth SHA1\n", check.PostureUnknown,
			map[string]check.Status{"OVPN-DATA-CIPHERS": check.Warn}},
		{"no encryption", "client\ncipher none\n", check.PostureUnknown,
			map[string]check.Status{"OVPN-DATA-CIPHERS": check.Fail}},
		{"static key", "secret static.key\n", check.PosturePartial,
			map[string]check.Status{"OVPN-SECRET": check.Warn}},
	} {
		mode := fs.FileMode(0o644)
		r := audit(t, c.src, mode)
		if r.Posture != c.posture {
			t.Errorf("%s: posture %s, want %s", c.name, r.Posture, c.posture)
		}
		for id, st := range c.want {
			res := r.Find(id)
			if res == nil || res.Status != st {
				t.Errorf("%s: %s = %+v, want %s", c.name, id, res, st)
				continue
			}
			if (st == check.Fail || st == check.Warn) && res.Fix == "" {
				t.Errorf("%s: %s has no fix", c.name, id)
			}
		}
		for _, res := range r.Results {
			if res.Evidence != check.EvidenceConfigured && res.Status != check.Unknown {
				t.Errorf("%s: %s evidence %q", c.name, res.ID, res.Evidence)
			}
			if strings.Contains(res.Detail, "0e1c") || strings.Contains(res.Detail, "BEGIN OpenVPN") {
				t.Errorf("%s: key material in %s", c.name, res.ID)
			}
		}
	}
	// Inline keys in a private file pass; no inline keys, no permission result.
	if r := audit(t, "client\n<tls-crypt>\n"+key+"</tls-crypt>\n", 0o600); r.Find("OVPN-CONF-PERMS").Status != check.Pass {
		t.Fatal("0600 should pass")
	}
	if r := audit(t, "client\n", 0o644); r.Find("OVPN-CONF-PERMS") != nil {
		t.Fatal("no inline keys, no permission check")
	}
}

func TestParseGroups(t *testing.T) {
	got := parseGroups("?*X25519MLKEM768/X25519:-secp256r1:DEFAULT")
	if len(got) != 4 || got[0].name != "x25519mlkem768" || got[0].removed || !got[2].removed || got[3].name != "default" {
		t.Fatalf("%+v", got)
	}
}

func TestRemotesIgnoreOutOfRangePorts(t *testing.T) {
	for _, src := range []string{"remote a\nport 99999\n", "remote a\nport 0\n", "remote a\nrport -5\n", "remote a\nport x\n"} {
		p, err := ParseProfile(strings.NewReader(src), "")
		if err != nil {
			t.Fatal(err)
		}
		if rs := p.Remotes(); len(rs) != 1 || rs[0].Port != 1194 {
			t.Errorf("%q: %+v", src, rs)
		}
	}
	p, _ := ParseProfile(strings.NewReader("remote a\nport 443\nrport 8443\n"), "")
	if rs := p.Remotes(); rs[0].Port != 8443 {
		t.Errorf("rport should win: %+v", rs)
	}
}
