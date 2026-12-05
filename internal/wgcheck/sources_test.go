package wgcheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// sourceHost fakes a host whose wg0 has two peers, key(10) and key(20), with
// rotating PSKs. procs maps a process name to its pids; files serves
// ReadFile; other answers the rest (ps, netbird status).
type sourceHost struct {
	procs map[string]string
	files map[string]string
	other func(name string, args []string) ([]byte, int, error)
}

func (h sourceHost) live(t *testing.T) *check.Report {
	t.Helper()
	var n atomic.Int64
	hs := time.Now().Unix()
	run := fakeRun(func(name string, args []string) ([]byte, int, error) {
		switch name {
		case "pgrep":
			if pids, ok := h.procs[args[len(args)-1]]; ok {
				return []byte(pids + "\n"), 0, nil
			}
			return nil, 1, nil
		case "wg":
			i := n.Add(1)
			return dumpAll(key(byte(i)), key(byte(i+100)), hs), 0, nil
		}
		if h.other != nil {
			return h.other(name, args)
		}
		return nil, 1, nil
	})
	read := func(path string) ([]byte, error) {
		if b, ok := h.files[path]; ok {
			return []byte(b), nil
		}
		return nil, errors.New("no such file")
	}
	return Live(context.Background(), run, LiveOptions{Watch: 60 * time.Millisecond, Interval: 5 * time.Millisecond, ReadFile: read})
}

func cmdline(args ...string) string { return strings.Join(args, "\x00") + "\x00" }

func notes(r *check.Report) string { return strings.Join(r.Notes, " ") }

func TestRosenpassCommandLineTiesEveryPeer(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rosenpass": "4321"}, files: map[string]string{
		"/proc/4321/cmdline": cmdline("rosenpass", "exchange", "public-key", "s.pub", "secret-key", "s.sec",
			"peer", "public-key", "a.pub", "wireguard", "wg0", key(10),
			"peer", "public-key", "b.pub", "wireguard", "wg0", key(20)),
	}}
	r := h.live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(notes(r), "rosenpass (pid 4321) feeds wg0") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

// A rosenpass process for wg0 that names only one of its two rotating peers
// does not account for the other: partial.
func TestRosenpassNamingAnotherPeerIsPartial(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rosenpass": "4321"}, files: map[string]string{
		"/proc/4321/cmdline": cmdline("rosenpass", "exchange", "peer", "public-key", "a.pub", "wireguard", "wg0", key(10)),
	}}
	r := h.live(t)
	if r.Posture != check.PosturePartial || !strings.Contains(notes(r), "names other peers than wg0/") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func TestRosenpassForAnotherInterfaceIsPartial(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rosenpass": "4321"}, files: map[string]string{
		"/proc/4321/cmdline": cmdline("rosenpass", "exchange", "peer", "public-key", "l.pub", "wireguard", "wg1", key(10)),
	}}
	r := h.live(t)
	if r.Posture != check.PosturePartial || !strings.Contains(notes(r), "feed other interfaces, not wg0") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func TestRosenpassExchangeConfig(t *testing.T) {
	cfg := `# device = "wg9" commented out
public_key = "s.pub"
[[peers]]
public_key = "a.pub"
device = "wg0" # the interface
peer = "` + key(10) + `"
[[peers]]
public_key = "b.pub"
device = "wg0"
peer = "` + key(20) + `"
[api]
device = "notapeer"
`
	h := sourceHost{procs: map[string]string{"rosenpass": "77"}, files: map[string]string{
		"/proc/77/cmdline":     cmdline("rosenpass", "exchange-config", "rp.toml"),
		"/proc/77/cwd/rp.toml": cfg,
	}}
	r := h.live(t)
	d := r.Find("WG-ROSENPASS").Detail
	if r.Posture != check.PosturePQ || !strings.Contains(d, "rosenpass (pid 77) feeds wg0") || strings.Contains(d, "wg9") || strings.Contains(d, "notapeer") {
		t.Fatalf("%s %q", r.Posture, d)
	}
}

func TestConfigTargets(t *testing.T) {
	got := configTargets([]byte("device = \"top\"\n[[peers]]\ndevice=\"a\" # x\npeer = \"k1\"\n  # device = \"b\"\n[peers.extra]\n[[peers]]\ndevice = \"c\"\n[other]\ndevice = \"d\"\n"))
	if fmt.Sprint(got) != "[{a k1} {c }]" {
		t.Fatal(got)
	}
}

func TestDaemonTargetsRejectsOddNames(t *testing.T) {
	args := []string{"rosenpass", "exchange", "wireguard", "wg0;rm -rf /", key(10), "wireguard", "wg0", "not-a-key", "wireguard", "ok0", key(10)}
	if got := daemonTargets("rosenpass", args, "1", nil); fmt.Sprint(got) != fmt.Sprint([]target{{"ok0", key(10)}}) {
		t.Fatal(got)
	}
}

func TestRpDevAndPsFallback(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rp": "9"}, other: func(name string, args []string) ([]byte, int, error) {
		if name == "ps" {
			return []byte("rp exchange /etc/rp/keys dev wg0 peer /etc/rp/peer\n"), 0, nil
		}
		return nil, 1, nil
	}}
	r := h.live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(r.Find("WG-ROSENPASS").Detail, "rp (pid 9) feeds wg0") {
		t.Fatalf("%s %+v", r.Posture, r.Find("WG-ROSENPASS"))
	}
	if got := daemonTargets("rp", strings.Fields("rp exchange /keys peer /p"), "1", nil); fmt.Sprint(got) != "[{rosenpass0 }]" {
		t.Fatalf("rp default device: %v", got)
	}
}

func TestUnreadableDaemonIsPartial(t *testing.T) {
	r := sourceHost{procs: map[string]string{"rosenpass": "5"}}.live(t)
	if r.Posture != check.PosturePartial || !strings.Contains(notes(r), "could not tie it to wg0") || !strings.Contains(notes(r), "Run as root") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func netbirdHost(qr10, qr20 bool) sourceHost {
	status := fmt.Sprintf(`{"quantumResistance":true,"quantumResistancePermissive":true,"peers":{"total":2,"details":[
		{"publicKey":%q,"quantumResistance":%t},{"publicKey":%q,"quantumResistance":%t}]}}`, key(10), qr10, key(20), qr20)
	return sourceHost{procs: map[string]string{"netbird": "100"}, other: func(name string, args []string) ([]byte, int, error) {
		if name == "netbird" && strings.Join(args, " ") == "status --json" {
			return []byte(status), 0, nil
		}
		return nil, 1, nil
	}}
}

func TestNetbirdAllPeersQuantumResistantIsPQ(t *testing.T) {
	r := netbirdHost(true, true).live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(notes(r), "NetBird reports Rosenpass active for wg0/") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

// One peer without Rosenpass: its rotating PSK does not come from NetBird's
// Rosenpass, so the interface is partial, and that peer gets a warning.
func TestNetbirdMixedPeersIsPartial(t *testing.T) {
	r := netbirdHost(true, false).live(t)
	var pass, warn int
	for _, res := range r.Results {
		if res.ID == "WG-NETBIRD-PEER" {
			switch res.Status {
			case check.Pass:
				pass++
			case check.Warn:
				warn++
			}
		}
	}
	if r.Posture != check.PosturePartial || pass != 1 || warn != 1 ||
		!strings.Contains(r.Find("WG-ROSENPASS").Detail, "1 of 2 peers") || !strings.Contains(notes(r), "NetBird reports no Rosenpass for wg0/") {
		t.Fatalf("%s pass=%d warn=%d %+v %v", r.Posture, pass, warn, r.Find("WG-ROSENPASS"), r.Notes)
	}
}

func TestNetbirdUnreadableStatusIsPartial(t *testing.T) {
	r := sourceHost{procs: map[string]string{"netbird": "100"}, other: func(string, []string) ([]byte, int, error) {
		return []byte("not json"), 0, nil
	}}.live(t)
	if r.Posture != check.PosturePartial || !strings.Contains(r.Find("WG-ROSENPASS").Detail, "could not be read") {
		t.Fatalf("%s %+v", r.Posture, r.Find("WG-ROSENPASS"))
	}
}
