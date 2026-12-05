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

// sourceHost fakes a host whose wg0 has two rotating PSKs. procs maps a
// process name to its pids; files serves ReadFile; other answers the rest
// (ps, netbird status).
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

func TestRosenpassCommandLineTiesInterface(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rosenpass": "4321"}, files: map[string]string{
		"/proc/4321/cmdline": cmdline("rosenpass", "exchange", "public-key", "s.pub", "secret-key", "s.sec",
			"peer", "public-key", "l.pub", "wireguard", "wg0", key(10)),
	}}
	r := h.live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(strings.Join(r.Notes, " "), "rosenpass (pid 4321) feeds wg0") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func TestRosenpassForAnotherInterfaceIsPartial(t *testing.T) {
	h := sourceHost{procs: map[string]string{"rosenpass": "4321"}, files: map[string]string{
		"/proc/4321/cmdline": cmdline("rosenpass", "exchange", "peer", "public-key", "l.pub", "wireguard", "wg1", key(10)),
	}}
	r := h.live(t)
	if r.Posture != check.PosturePartial || !strings.Contains(strings.Join(r.Notes, " "), "feed other interfaces, not wg0") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func TestRosenpassExchangeConfig(t *testing.T) {
	cfg := `# device = "wg9" commented out
[[peers]]
public_key = "l.pub"
device = "wg0" # the interface
peer = "` + key(10) + `"
`
	h := sourceHost{procs: map[string]string{"rosenpass": "77"}, files: map[string]string{
		"/proc/77/cmdline":     cmdline("rosenpass", "exchange-config", "rp.toml"),
		"/proc/77/cwd/rp.toml": cfg,
	}}
	r := h.live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(r.Find("WG-ROSENPASS").Detail, "rosenpass (pid 77) feeds wg0") ||
		strings.Contains(r.Find("WG-ROSENPASS").Detail, "wg9") {
		t.Fatalf("%s %+v", r.Posture, r.Find("WG-ROSENPASS"))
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
	if got := daemonInterfaces("rp", strings.Fields("rp exchange /keys peer /p"), "1", nil); fmt.Sprint(got) != "[rosenpass0]" {
		t.Fatalf("rp default device: %v", got)
	}
}

func TestUnreadableDaemonStaysPQWithNote(t *testing.T) {
	r := sourceHost{procs: map[string]string{"rosenpass": "5"}}.live(t)
	if r.Posture != check.PosturePQ || !strings.Contains(strings.Join(r.Notes, " "), "could not tie it to wg0") {
		t.Fatalf("%s %v", r.Posture, r.Notes)
	}
}

func TestNetbirdStatusPerPeer(t *testing.T) {
	status := fmt.Sprintf(`{"quantumResistance":true,"quantumResistancePermissive":true,"peers":{"total":2,"details":[
		{"publicKey":%q,"quantumResistance":true},{"publicKey":%q,"quantumResistance":false}]}}`, key(10), key(20))
	h := sourceHost{procs: map[string]string{"netbird": "100"}, other: func(name string, args []string) ([]byte, int, error) {
		if name == "netbird" && strings.Join(args, " ") == "status --json" {
			return []byte(status), 0, nil
		}
		return nil, 1, nil
	}}
	r := h.live(t)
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
	if pass != 1 || warn != 1 || !strings.Contains(r.Find("WG-ROSENPASS").Detail, "1 of 2 peers") ||
		!strings.Contains(strings.Join(r.Notes, " "), "NetBird agent lists the peers of wg0") {
		t.Fatalf("pass=%d warn=%d %+v %v", pass, warn, r.Find("WG-ROSENPASS"), r.Notes)
	}

	bad := sourceHost{procs: map[string]string{"netbird": "100"}, other: func(string, []string) ([]byte, int, error) {
		return []byte("not json"), 0, nil
	}}.live(t)
	if bad.Posture != check.PosturePQ || !strings.Contains(bad.Find("WG-ROSENPASS").Detail, "could not be read") {
		t.Fatalf("unreadable status: %s %+v", bad.Posture, bad.Find("WG-ROSENPASS"))
	}
}

func TestConfigDevicesIgnoresComments(t *testing.T) {
	got := configDevices([]byte("device = \"a\"\n  # device = \"b\"\ndevice=\"c\" # x\npeer = \"d\"\n"))
	if fmt.Sprint(got) != "[a c]" {
		t.Fatal(got)
	}
}
