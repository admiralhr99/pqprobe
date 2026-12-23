package openvpn

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLabServers runs against real OpenVPN servers when PQPROBE_OPENVPN_LAB
// names a directory with the keys and running servers that testdata/lab.sh
// sets up (127.0.0.1: plain udp 11194 and tcp 11294, tls-auth 11195,
// tls-crypt 11196 and tcp 11296, tls-crypt-v2 11197). PQPROBE_OPENVPN_GROUP
// names the group the servers must negotiate (default: any).
func TestLabServers(t *testing.T) {
	dir := os.Getenv("PQPROBE_OPENVPN_LAB")
	if dir == "" {
		t.Skip("PQPROBE_OPENVPN_LAB not set")
	}
	want := os.Getenv("PQPROBE_OPENVPN_GROUP")
	for _, c := range []struct {
		name, proto, port, conf string
	}{
		{"plain", "udp", "11194", ""},
		{"plain-tcp", "tcp", "11294", ""},
		{"tls-auth", "udp", "11195", "tls-auth ta.key 1\n"},
		{"tls-crypt", "udp", "11196", "tls-crypt tc.key\n"},
		{"tls-crypt-tcp", "tcp", "11296", "tls-crypt tc.key\n"},
		{"tls-crypt-v2", "udp", "11197", "tls-crypt-v2 v2cli.key\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := ParseProfile(strings.NewReader("client\n"+c.conf), filepath.Join(dir, "client.ovpn"))
			if err != nil {
				t.Fatal(err)
			}
			w, err := p.ClientWrap()
			if err != nil {
				t.Fatal(err)
			}
			st := &Stats{}
			d := &Dialer{Base: &net.Dialer{}, Proto: c.proto, Wrap: w, Stats: st}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+c.port)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			certReq := false
			tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, //nolint:gosec
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					certReq = true
					return &tls.Certificate{}, nil
				}})
			if err := tc.HandshakeContext(ctx); err != nil {
				t.Fatalf("TLS over %s: %v", conn, err)
			}
			cs := tc.ConnectionState()
			if !certReq || len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].Subject.CommonName != "lab-server" {
				t.Fatalf("certReq=%v peer=%v", certReq, cs.PeerCertificates)
			}
			if want != "" && cs.CurveID.String() != want {
				t.Fatalf("negotiated %s, want %s", cs.CurveID, want)
			}
			t.Logf("%s: %s, %s", conn, cs.CurveID, tls.CipherSuiteName(cs.CipherSuite))
			if st.Opened.Load() != 1 {
				t.Fatalf("stats: %+v", st)
			}
		})
	}
	// Without the key a tls-crypt server stays silent.
	d := &Dialer{Base: &net.Dialer{}, Proto: "udp", Stats: &Stats{}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", "127.0.0.1:11196"); err == nil {
		t.Fatal("tls-crypt server answered a plain reset")
	} else if d.Stats.NoReset.Load()+d.Stats.Failed.Load() != 1 {
		t.Fatalf("stats after silence: %v", err)
	}
}
