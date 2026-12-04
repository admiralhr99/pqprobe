package wgcheck

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func key(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

var zeroKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

func conf(t *testing.T, s string) *Conf {
	t.Helper()
	c, err := ParseConf(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func peerBlock(label, psk string) string {
	s := "[Peer]\n"
	if label != "" {
		s += "# " + label + "\n"
	}
	s += "PublicKey = " + key(100) + "\nAllowedIPs = 10.0.0.0/24\n"
	if psk != "" {
		s += "PresharedKey = " + psk + "\n"
	}
	return s
}

func TestParseConf(t *testing.T) {
	c := conf(t, "[Interface]\nPrivateKey = "+key(1)+"\nAddress = 10.0.0.2/32 # inline\n\n"+
		peerBlock("peer-a", key(2))+"\n[Peer]\nPublicKey = "+key(50)+"\nAllowedIPs = 0.0.0.0/0, ::/0\n")
	if c.Interface["address"] != "10.0.0.2/32" {
		t.Fatalf("interface %v", c.Interface)
	}
	if len(c.Peers) != 2 || c.Peers[0].Label != "peer-a" || c.Peers[0].PresharedKey == "" {
		t.Fatalf("peers %+v", c.Peers)
	}
	if len(c.Peers[1].AllowedIPs) != 2 || c.Peers[1].PresharedKey != "" {
		t.Fatalf("second peer %+v", c.Peers[1])
	}
}

func TestParseConfErrors(t *testing.T) {
	if _, err := ParseConf(strings.NewReader("[Interface]\nnot a pair\n")); err == nil {
		t.Error("line without = accepted")
	}
	if _, err := ParseConf(strings.NewReader("PrivateKey = x\n")); err == nil {
		t.Error("key outside a section accepted")
	}
}

func TestAnalyzeConfMissingPSKIsClassical(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", "")), 0o600, true)
	if r.Posture != check.PostureClassical {
		t.Fatalf("posture %s", r.Posture)
	}
	if res := r.Find("WG-PSK"); res.Status != check.Fail || res.Fix == "" {
		t.Fatalf("%+v", res)
	}
}

// A static PSK protects recorded traffic only while it stays secret and gives
// no post-quantum forward secrecy, so a file can never earn pq.
func TestAnalyzeConfStaticPSKIsPartial(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7))), 0o600, true)
	if r.Posture != check.PosturePartial || r.Find("WG-PSK").Status != check.Pass {
		t.Fatalf("%+v", r)
	}
	if r.Auth != check.AuthClassical {
		t.Fatalf("auth %q", r.Auth)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "forward secrecy") {
		t.Fatalf("notes do not explain the partial rating: %v", r.Notes)
	}
	if r.Find("WG-PSK-STATIC") == nil {
		t.Fatal("static PSK should carry the rotation note")
	}
	if r.Find("WG-CONF-PERMS").Status != check.Pass {
		t.Fatal("0600 should pass")
	}
}

func TestAnalyzeConfBadPSKs(t *testing.T) {
	for name, psk := range map[string]string{"zero": zeroKey, "short": "AAAA", "not base64": "!!!notbase64!!!"} {
		r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", psk)), 0o600, true)
		if r.Posture != check.PostureClassical || r.Find("WG-PSK").Status != check.Fail {
			t.Errorf("%s: posture %s, %+v", name, r.Posture, r.Find("WG-PSK"))
		}
	}
}

func TestAnalyzeConfMixedIsPartial(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7))+peerBlock("b", "")), 0o600, true)
	if r.Posture != check.PosturePartial {
		t.Fatalf("posture %s", r.Posture)
	}
}

func TestAnalyzeConfPSKReuseWarns(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7))+peerBlock("b", key(7))), 0o600, true)
	if res := r.Find("WG-PSK-REUSE"); res == nil || res.Status != check.Warn {
		t.Fatalf("reuse not flagged: %+v", r.Results)
	}
}

func TestAnalyzeConfPermissions(t *testing.T) {
	c := conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7)))
	if r := AnalyzeConf("t.conf", c, 0o644, true); r.Find("WG-CONF-PERMS").Status != check.Fail {
		t.Fatal("0644 with keys should fail")
	}
	if r := AnalyzeConf("t.conf", c, 0, false); r.Find("WG-CONF-PERMS") != nil {
		t.Fatal("unknown mode must not produce a result")
	}
}

func TestAnalyzeConfNeverEmitsKeyMaterial(t *testing.T) {
	psk, priv := key(7), key(1)
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+priv+"\n"+peerBlock("a", psk)), 0o600, true)
	dump := fmt.Sprintf("%+v", r)
	for _, secret := range []string{psk, priv} {
		if strings.Contains(dump, secret) {
			t.Fatal("report leaks key material")
		}
	}
}

func TestAnalyzeConfNoPeersIsUnknown(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"), 0o600, true)
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture %s", r.Posture)
	}
}

// ---- live ----

func dumpAll(pskA, pskB string, hs int64) []byte {
	iface := "wg0\tpriv\tpub\t51820\toff"
	peer := func(pub, psk string) string {
		if psk == "" {
			psk = "(none)"
		}
		return fmt.Sprintf("wg0\t%s\t%s\t1.2.3.4:51820\t10.0.0.0/24\t%d\t100\t200\t25", pub, psk, hs)
	}
	return []byte(iface + "\n" + peer(key(10), pskA) + "\n" + peer(key(20), pskB) + "\n")
}

func TestParseDump(t *testing.T) {
	ps, err := ParseDump(dumpAll(key(1), "", 0), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || !ps[0].HasPSK || ps[1].HasPSK || !ps[1].Handshake.IsZero() {
		t.Fatalf("%+v", ps)
	}
	if strings.Contains(fmt.Sprintf("%+v", ps), key(1)) {
		t.Fatal("PSK value retained in LivePeer")
	}
	// single-interface form has no leading interface column
	single := "priv\tpub\t51820\toff\n" + key(10) + "\t" + key(1) + "\t(none)\t10.0.0.0/24\t0\t0\t0\toff\n"
	if ps, err := ParseDump([]byte(single), false); err != nil || len(ps) != 1 {
		t.Fatalf("single: %v %+v", err, ps)
	}
	if _, err := ParseDump([]byte("a\tb\tc\n"), true); err == nil {
		t.Error("malformed line accepted")
	}
}

type fakeRun func(name string, args []string) ([]byte, int, error)

func (f fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, int, error) {
	return f(name, args)
}

func TestLiveFlagsMissingPSK(t *testing.T) {
	hs := time.Now().Add(-10 * time.Second).Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 1, nil
		}
		return dumpAll(key(1), "", hs), 0, nil
	})
	r := Live(context.Background(), run, LiveOptions{})
	if r.Posture != check.PosturePartial {
		t.Fatalf("posture %s", r.Posture)
	}
	var pass, fail int
	for _, res := range r.Results {
		if res.ID == "WG-LIVE-PSK" {
			if res.Status == check.Pass {
				pass++
			} else if res.Status == check.Fail {
				fail++
			}
		}
	}
	if pass != 1 || fail != 1 {
		t.Fatalf("pass=%d fail=%d: %+v", pass, fail, r.Results)
	}
}

func TestLiveDetectsRotation(t *testing.T) {
	var n atomic.Int64
	hs := time.Now().Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 0, nil
		}
		return dumpAll(key(byte(n.Add(1))), key(200), hs), 0, nil
	})
	r := Live(context.Background(), run, LiveOptions{Watch: 60 * time.Millisecond, Interval: 5 * time.Millisecond})
	var rotated, static int
	for _, res := range r.Results {
		if res.ID == "WG-LIVE-ROTATION" {
			if res.Status == check.Pass {
				rotated++
			} else if res.Status == check.Info {
				static++
			}
		}
	}
	if rotated != 1 || static != 1 {
		t.Fatalf("rotated=%d static=%d: %+v", rotated, static, r.Results)
	}
	if rd := r.Find("WG-ROSENPASS"); rd == nil || !strings.Contains(rd.Detail, "running") {
		t.Fatalf("rosenpass result %+v", rd)
	}
	if strings.Contains(fmt.Sprintf("%+v", r), key(200)) {
		t.Fatal("PSK leaked into the report")
	}
}

func TestLiveStaleHandshakeWarns(t *testing.T) {
	old := time.Now().Add(-time.Hour).Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 1, nil
		}
		return dumpAll(key(1), key(2), old), 0, nil
	})
	r := Live(context.Background(), run, LiveOptions{})
	for _, res := range r.Results {
		if res.ID == "WG-LIVE-HANDSHAKE" && res.Status != check.Warn {
			t.Fatalf("stale handshake not flagged: %+v", res)
		}
	}
}

func TestLiveUnavailableIsUnknown(t *testing.T) {
	for name, run := range map[string]fakeRun{
		"not installed": func(string, []string) ([]byte, int, error) { return nil, -1, fmt.Errorf("executable file not found") },
		"no permission": func(string, []string) ([]byte, int, error) {
			return []byte("Unable to access interface: Operation not permitted"), 1, nil
		},
	} {
		r := Live(context.Background(), run, LiveOptions{})
		if r.Posture != check.PostureUnknown || r.Find("WG-LIVE").Status != check.Unknown {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestCurve25519NoteInConfAndLive(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7))), 0o600, true)
	res := r.Find("WG-CURVE25519")
	if res == nil || res.Status != check.Info || !strings.Contains(res.Detail, "PSK") {
		t.Fatalf("conf: %+v", res)
	}
	if r.Posture != check.PosturePartial {
		t.Fatalf("an advisory must not change the posture, got %s", r.Posture)
	}
	hs := time.Now().Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 1, nil
		}
		return dumpAll(key(1), key(2), hs), 0, nil
	})
	if lr := Live(context.Background(), run, LiveOptions{}); lr.Find("WG-CURVE25519") == nil {
		t.Fatal("live report lacks the Curve25519 note")
	}
}
