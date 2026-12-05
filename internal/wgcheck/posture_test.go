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

func TestParseConfKeepsEveryHookLine(t *testing.T) {
	c := conf(t, "[Interface]\nPrivateKey = "+key(1)+"\nPostUp = iptables -I INPUT -j ACCEPT\nPostUp = systemctl start rosenpass-wg0\n"+peerBlock("a", ""))
	if !strings.Contains(c.Interface["postup"], "iptables") || !strings.Contains(c.Interface["postup"], "rosenpass") {
		t.Fatalf("postup %q", c.Interface["postup"])
	}
}

// Rosenpass sets the PSK at runtime, so a file without one must not be called
// classical when its hooks start Rosenpass.
func TestAnalyzeConfRosenpassHookIsUnknown(t *testing.T) {
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\nPostUp = rosenpass exchange-config /etc/rp.toml &\n"+peerBlock("a", "")), 0o600, true)
	if r.Posture != check.PostureUnknown {
		t.Fatalf("posture %s", r.Posture)
	}
	res := r.Find("WG-PSK")
	if res.Status != check.Unknown || !strings.Contains(res.Detail, "wireguard live --watch") {
		t.Fatalf("%+v", res)
	}
	// A hook without Rosenpass changes nothing.
	r = AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\nPostUp = iptables -I INPUT -j ACCEPT\n"+peerBlock("a", "")), 0o600, true)
	if r.Posture != check.PostureClassical || r.Find("WG-PSK").Status != check.Fail {
		t.Fatalf("plain hook: %s %+v", r.Posture, r.Find("WG-PSK"))
	}
}

func TestAnalyzeConfPSKEqualToAKeyFails(t *testing.T) {
	pub := key(100) // peerBlock's public key
	for name, tc := range map[string]struct{ priv, psk string }{
		"public key":  {key(1), pub},
		"private key": {key(1), key(1)},
	} {
		r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+tc.priv+"\n"+peerBlock("a", tc.psk)), 0o600, true)
		res := r.Find("WG-PSK")
		if r.Posture != check.PostureClassical || res.Status != check.Fail || !strings.Contains(res.Detail, "equals") {
			t.Errorf("%s: %s %+v", name, r.Posture, res)
		}
		if strings.Contains(fmt.Sprintf("%+v", r), tc.psk) {
			t.Errorf("%s: key material in the report", name)
		}
	}
}

func TestAnalyzeConfPSKPatternWarns(t *testing.T) {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte('a' + i%4) // four distinct values
	}
	r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", base64.StdEncoding.EncodeToString(b))), 0o600, true)
	res := r.Find("WG-PSK-PATTERN")
	if res == nil || res.Status != check.Warn || !strings.Contains(res.Detail, "4 distinct") {
		t.Fatalf("%+v", r.Results)
	}
	if r.Find("WG-PSK").Status != check.Pass || r.Posture != check.PosturePartial {
		t.Fatal("a patterned PSK is still a PSK")
	}
	if r := AnalyzeConf("t.conf", conf(t, "[Interface]\nPrivateKey = "+key(1)+"\n"+peerBlock("a", key(7))), 0o600, true); r.Find("WG-PSK-PATTERN") != nil {
		t.Fatal("32 distinct bytes flagged")
	}
}

func TestConfPosture(t *testing.T) {
	for _, tc := range []struct {
		peers, valid, runtime, missing int
		want                           check.Posture
	}{
		{1, 0, 0, 1, check.PostureClassical},
		{2, 1, 0, 1, check.PosturePartial},
		{2, 0, 1, 1, check.PosturePartial},
		{2, 1, 1, 0, check.PostureUnknown},
		{2, 2, 0, 0, check.PosturePartial},
	} {
		if got := confPosture(tc.peers, tc.valid, tc.runtime, tc.missing); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestLivePosture(t *testing.T) {
	for _, tc := range []struct {
		peers, withPSK, rotated int
		watched, daemon         bool
		want                    check.Posture
	}{
		{2, 0, 0, true, true, check.PostureClassical},
		{2, 1, 1, true, true, check.PosturePartial},
		{2, 2, 0, false, true, check.PosturePartial}, // not watched: static as far as pqprobe can tell
		{2, 2, 1, true, true, check.PosturePartial},  // one PSK did not rotate
		{2, 2, 2, true, false, check.PosturePartial}, // rotation from an unknown source
		{2, 2, 2, true, true, check.PosturePQ},
	} {
		if got := livePosture(tc.peers, tc.withPSK, tc.rotated, tc.watched, tc.daemon); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

// rotatingRun serves a dump whose two PSKs change on every sample; pgrep finds
// only the named daemon.
func rotatingRun(daemon string) fakeRun {
	var n atomic.Int64
	hs := time.Now().Unix()
	return func(name string, args []string) ([]byte, int, error) {
		if name == "pgrep" {
			if len(args) == 2 && args[1] == daemon {
				return nil, 0, nil
			}
			return nil, 1, nil
		}
		i := n.Add(1)
		return dumpAll(key(byte(i)), key(byte(i+100)), hs), 0, nil
	}
}

// A rosenpass or netbird process whose targets cannot be read does not tie
// the rotation to the interface: partial, with a note saying why.
func TestLiveRotationWithUntiedDaemonIsPartial(t *testing.T) {
	for _, daemon := range []string{"rosenpass", "netbird"} {
		r := Live(context.Background(), rotatingRun(daemon), LiveOptions{Watch: 60 * time.Millisecond, Interval: 5 * time.Millisecond})
		if r.Posture != check.PosturePartial || !strings.Contains(strings.Join(r.Notes, " "), "could not tie") {
			t.Fatalf("%s: posture %s %v", daemon, r.Posture, r.Notes)
		}
		if rd := r.Find("WG-ROSENPASS"); rd == nil || !strings.Contains(strings.ToLower(rd.Detail), daemon) {
			t.Fatalf("%s: %+v", daemon, rd)
		}
		if rot := r.Find("WG-LIVE-ROTATION"); rot == nil || !strings.Contains(rot.Detail, "not visible") {
			t.Fatalf("%s: rotation detail must not claim a source: %+v", daemon, rot)
		}
	}
	r := Live(context.Background(), rotatingRun("none"), LiveOptions{Watch: 60 * time.Millisecond, Interval: 5 * time.Millisecond})
	if r.Posture != check.PosturePartial || !strings.Contains(strings.Join(r.Notes, " "), "source of the keys is unknown") {
		t.Fatalf("no daemon: %s %v", r.Posture, r.Notes)
	}
}

func TestLiveWithoutWatchIsPartial(t *testing.T) {
	hs := time.Now().Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 0, nil
		}
		return dumpAll(key(1), key(2), hs), 0, nil
	})
	r := Live(context.Background(), run, LiveOptions{})
	if r.Posture != check.PosturePartial || !strings.Contains(strings.Join(r.Notes, " "), "--watch") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
	if r.Auth != check.AuthClassical {
		t.Fatalf("auth %q", r.Auth)
	}
}

// A single interface is dumped without an interface column: labels must still
// name the interface, and a static PSK on a peer that never shook hands says
// why Rosenpass could not have rotated it.
func TestLiveSingleInterfaceLabelsAndIdlePeer(t *testing.T) {
	single := []byte("priv\tpub\t51820\toff\n" + key(10) + "\t" + key(1) + "\t(none)\t10.0.0.0/24\t0\t0\t0\toff\n")
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 0, nil
		}
		return single, 0, nil
	})
	r := Live(context.Background(), run, LiveOptions{Iface: "pqwg0", Watch: 20 * time.Millisecond, Interval: 5 * time.Millisecond})
	psk := r.Find("WG-LIVE-PSK")
	if psk == nil || !strings.HasPrefix(psk.Subject, "pqwg0/") {
		t.Fatalf("label %+v", psk)
	}
	if rot := r.Find("WG-LIVE-ROTATION"); rot == nil || !strings.Contains(rot.Detail, "no recent handshake") {
		t.Fatalf("%+v", rot)
	}
}

func TestLiveFlagsPSKEqualToPublicKey(t *testing.T) {
	hs := time.Now().Unix()
	run := fakeRun(func(name string, _ []string) ([]byte, int, error) {
		if name == "pgrep" {
			return nil, 1, nil
		}
		return dumpAll(key(10), key(2), hs), 0, nil // peer A's PSK is its own public key
	})
	r := Live(context.Background(), run, LiveOptions{})
	var failed bool
	for _, res := range r.Results {
		if res.ID == "WG-LIVE-PSK" && res.Status == check.Fail && strings.Contains(res.Detail, "public key") {
			failed = true
		}
	}
	if !failed || r.Posture != check.PosturePartial {
		t.Fatalf("%s %+v", r.Posture, r.Results)
	}
}
