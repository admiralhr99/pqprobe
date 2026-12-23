package openvpn

import (
	"fmt"
	"strings"
	"testing"
)

// FuzzOpen feeds arbitrary datagrams to the control-packet decoder in every
// protection mode: it reads what a remote, untrusted server sends.
func FuzzOpen(f *testing.F) {
	key, _ := testStaticKey()
	var wraps []Wrap
	for _, conf := range []string{"", "tls-auth [inline] 1\n<tls-auth>\n" + key + "</tls-auth>\n", "<tls-crypt>\n" + key + "</tls-crypt>\n"} {
		p, err := ParseProfile(strings.NewReader("client\n"+conf), "")
		if err != nil {
			f.Fatal(err)
		}
		w, err := p.ClientWrap()
		if err != nil {
			f.Fatal(err)
		}
		wraps = append(wraps, w)
	}
	pk := &packet{op: opControlV1, session: [8]byte{1}, acks: []uint32{0}, remote: [8]byte{2}, id: 1, payload: []byte("hi")}
	for _, w := range wraps {
		srv := serverSide(w)
		f.Add(srv.seal(pk, [replayLen]byte{}))
	}
	f.Add([]byte{opAckV1 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, w := range wraps {
			_, _ = w.open(b)
		}
	})
}

// FuzzProfile parses arbitrary configuration text, derives the client
// protection and the audit, and checks that key material never reaches the
// report.
func FuzzProfile(f *testing.F) {
	key, _ := testStaticKey()
	f.Add("client\nremote vpn.example.com 1194 udp\nport 99999\ntls-groups X25519MLKEM768:-x25519\n<tls-crypt>\n" + key + "</tls-crypt>\n")
	f.Add("tls-auth [inline] 7\nauth md4\n<tls-auth>\n" + key + "</tls-auth>\n")
	f.Add("<tls-crypt-v2>\n" + v2Begin + "\nAAAA\n" + v2End + "\n</tls-crypt-v2>\n")
	f.Add("remote \"a b\" 'c' \\\n<ca>\n</ca>\nsecret x\n")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseProfile(strings.NewReader(s), "")
		if err != nil {
			return
		}
		_ = p.Remotes()
		_, _ = p.ClientWrap()
		_ = p.CAPool()
		r := AnalyzeConf("fuzz.ovpn", p, 0o644, true)
		dump := fmt.Sprintf("%+v", r)
		for _, b := range secretKeyBlocks {
			for _, line := range strings.Split(p.Inline[b], "\n") {
				if len(line) >= 24 && !strings.HasPrefix(line, "-----") && strings.Contains(dump, line) {
					t.Fatalf("key material from <%s> in the report", b)
				}
			}
		}
	})
}
