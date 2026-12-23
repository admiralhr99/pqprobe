package ikeprobe

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// TestIKEOracle probes a real IKEv2 responder when PQPROBE_IKE names it
// (host:port) and checks the mode PQPROBE_IKE_MODE expects. CI runs it against
// Ubuntu's strongSwan 5.9, which has no ML-KEM: classical-only.
func TestIKEOracle(t *testing.T) {
	addr, want := os.Getenv("PQPROBE_IKE"), os.Getenv("PQPROBE_IKE_MODE")
	if addr == "" || want == "" {
		t.Skip("PQPROBE_IKE and PQPROBE_IKE_MODE not set")
	}
	host, port := splitAddr(t, addr)
	r := Probe(context.Background(), Options{Host: host, Port: port, Timeout: 8 * time.Second, Thorough: true})
	if r.Mode != want {
		t.Fatalf("mode %s, want %s: %+v", r.Mode, want, r.Results)
	}
	if sa := r.Find("IKE-SA-INIT"); sa == nil || sa.Status == check.Unknown {
		t.Fatalf("no answer: %+v", sa)
	}
	if want == check.ModeClassicalOnly {
		if res := r.Find("IKE-KE-HYBRID"); res == nil || res.Status != check.Fail {
			t.Fatalf("IKE-KE-HYBRID: %+v", res)
		}
	}
	for _, res := range r.Results {
		t.Logf("%s %s %s", res.ID, res.Status, res.Detail)
	}
}

func splitAddr(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return h, n
}
