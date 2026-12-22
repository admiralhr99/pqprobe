package sshprobe

import (
	"context"
	"crypto/elliptic"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// newMLDSAP384HostKey is a test-server host key in OpenSSH's
// ssh-mldsa87-p384 layout.
func newMLDSAP384HostKey(t *testing.T) *testHostKey {
	k := newMLDSAP384Key(t)
	return &testHostKey{
		algs: []string{mldsaP384Name},
		blob: append(ss([]byte(mldsaP384Name)), ss(k.data(t))...),
		sign: func(_ string, h []byte) []byte {
			return append(ss([]byte(mldsaP384Name)), ss(k.sign(t, h, compositeLabelP384))...)
		},
	}
}

// closedPort is a local port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestSSHRequireCNSA2(t *testing.T) {
	k1024, k768 := "mlkem1024nistp384-sha384", "mlkem768x25519-sha256"
	for _, c := range []struct {
		name   string
		srv    *testSSH
		status check.Status
		want   []string
		absent []string
	}{
		{"ML-DSA-87/P-384 host key", &testSSH{kex: []string{k768, k1024}, hostKeys: []*testHostKey{newEd25519HostKey(t), newMLDSAP384HostKey(t)}},
			check.Pass, []string{"ssh-mldsa87-p384 signature verified"}, []string{"classical"}},
		{"P-384 host key next to Ed25519", &testSSH{kex: []string{k768, k1024}, hostKeys: []*testHostKey{newEd25519HostKey(t), newECDSAHostKey(t, elliptic.P384(), "nistp384")}},
			check.Pass, []string{"ecdsa-sha2-nistp384 signature verified", "classical"}, nil},
		{"no ML-KEM-1024", &testSSH{kex: []string{k768}, hostKeys: []*testHostKey{newECDSAHostKey(t, elliptic.P384(), "nistp384")}},
			check.Fail, []string{"mlkem1024nistp384-sha384 is not offered"}, nil},
		{"only Ed25519 and P-256", &testSSH{kex: []string{k1024}, hostKeys: []*testHostKey{newEd25519HostKey(t), newECDSAHostKey(t, elliptic.P256(), "nistp256")}},
			check.Fail, []string{"no host key of these types", "ssh-ed25519"}, nil},
		{"bad signature", &testSSH{kex: []string{k1024}, hostKeys: []*testHostKey{newECDSAHostKey(t, elliptic.P384(), "nistp384")}, behave: map[string]behaviour{k1024: behaveBadSig}},
			check.Fail, []string{"did not complete"}, nil},
		{"silent server", &testSSH{kex: []string{k1024}, hostKeys: []*testHostKey{newECDSAHostKey(t, elliptic.P384(), "nistp384")}, behave: map[string]behaviour{k1024: behaveSilent}},
			check.Unknown, []string{"no clear answer"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := tOpts(startTestSSH(t, c.srv))
			o.Require, o.Timeout = RequireCNSA2, 2*time.Second
			rep := Probe(context.Background(), o)
			r := rep.Find("SSH-REQUIRE")
			if r == nil || r.Status != c.status {
				t.Fatalf("%+v", r)
			}
			for _, w := range c.want {
				if !strings.Contains(r.Detail, w) {
					t.Errorf("detail %q lacks %q", r.Detail, w)
				}
			}
			for _, w := range c.absent {
				if strings.Contains(r.Detail, w) {
					t.Errorf("detail %q has %q", r.Detail, w)
				}
			}
			if (r.Status == check.Fail) != (r.Fix != "") {
				t.Errorf("fix %q with %s", r.Fix, r.Status)
			}
		})
	}
	// A server that cannot be reached leaves the gate undecided, not absent.
	dead := tOpts(closedPort(t))
	dead.Require, dead.Timeout, dead.Retries = RequireCNSA2, time.Second, 0
	if r := Probe(context.Background(), dead).Find("SSH-REQUIRE"); r == nil || r.Status != check.Unknown {
		t.Fatalf("unreachable: %+v", r)
	}
	// Without --require cnsa2 there is no SSH-REQUIRE.
	o := tOpts(startTestSSH(t, &testSSH{kex: []string{k1024}, hostKeys: []*testHostKey{newEd25519HostKey(t)}}))
	if r := Probe(context.Background(), o).Find("SSH-REQUIRE"); r != nil {
		t.Fatalf("%+v", r)
	}
}
