package wgcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// tie says how far a post-quantum PSK exchange on this host is tied to one
// WireGuard interface.
type tie int

const (
	tieNone      tie = iota // no rosenpass, rp or netbird process on this host
	tieElsewhere            // such processes run, and every one of them serves other interfaces
	tieUnproven             // a process runs whose interfaces could not be read
	tieLinked               // a process names this interface, or NetBird lists its peers
)

// pskSources is what pqprobe found about the processes that feed WireGuard
// PSKs from a post-quantum key exchange: rosenpass (its command line or its
// exchange-config file names the interface and peers), rp (its dev option),
// and the NetBird agent (`netbird status --json` lists its peers' WireGuard
// keys and whether each runs Rosenpass).
type pskSources struct {
	lookedUp bool                // pgrep could run
	running  bool                // a rosenpass, rp or netbird process runs
	ifaces   map[string][]string // interface -> the processes that name it
	open     []string            // processes whose interfaces could not be read
	nbPeers  map[string]bool     // NetBird: peer WireGuard key -> Rosenpass active for it
	lines    []string            // what was found, for the report
}

// maxConfig bounds how much of a rosenpass config file is read.
const maxConfig = 1 << 20

func readFileLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxConfig))
}

func findPSKSources(ctx context.Context, run sysrun.Runner, readFile func(string) ([]byte, error)) pskSources {
	s := pskSources{ifaces: map[string][]string{}}
	pids := func(name string) ([]string, bool) {
		out, exit, err := run.Run(ctx, "pgrep", "-x", name)
		if err != nil {
			return nil, false
		}
		s.lookedUp = true
		if exit != 0 {
			return nil, false
		}
		s.running = true
		var ps []string
		for _, f := range strings.Fields(string(out)) {
			if _, err := strconv.Atoi(f); err == nil {
				ps = append(ps, f)
			}
		}
		if len(ps) == 0 {
			ps = []string{""} // running, pid not reported
		}
		return ps, true
	}

	for _, name := range []string{"rosenpass", "rp"} {
		list, ok := pids(name)
		if !ok {
			continue
		}
		for _, pid := range list {
			who := name
			var ifs []string
			if pid != "" {
				who = fmt.Sprintf("%s (pid %s)", name, pid)
				ifs = daemonInterfaces(name, processArgs(ctx, run, readFile, pid), pid, readFile)
			}
			if len(ifs) == 0 {
				s.open = append(s.open, who)
				s.lines = append(s.lines, who+" is running, but the interface it feeds could not be read from its command line or config")
				continue
			}
			for _, i := range ifs {
				s.ifaces[i] = append(s.ifaces[i], who)
			}
			s.lines = append(s.lines, who+" feeds "+strings.Join(ifs, ", "))
		}
	}

	if _, ok := pids("netbird"); ok {
		peers, line, err := netbirdStatus(ctx, run)
		if err != nil {
			s.open = append(s.open, "netbird")
			s.lines = append(s.lines, "NetBird agent is running, but `netbird status --json` could not be read ("+err.Error()+"), so its Rosenpass setting is unknown")
		} else {
			s.nbPeers = peers
			s.lines = append(s.lines, line)
		}
	}
	return s
}

// processArgs reads a process's arguments: /proc/<pid>/cmdline on Linux
// (exact, NUL-separated), otherwise `ps -o args=`.
func processArgs(ctx context.Context, run sysrun.Runner, readFile func(string) ([]byte, error), pid string) []string {
	if b, err := readFile("/proc/" + pid + "/cmdline"); err == nil && len(b) > 0 {
		return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	out, exit, err := run.Run(ctx, "ps", "-o", "args=", "-p", pid)
	if err != nil || exit != 0 {
		return nil
	}
	return strings.Fields(string(out))
}

// daemonInterfaces names the WireGuard interfaces a rosenpass or rp process
// feeds. rosenpass: `... peer ... wireguard <dev> <peer-key> ...` on the
// command line, or `exchange-config <file>` whose peers carry
// `device = "<dev>"`. rp: `exchange ... dev <dev>`, default rosenpass0.
func daemonInterfaces(name string, args []string, pid string, readFile func(string) ([]byte, error)) []string {
	seen := map[string]bool{}
	var out []string
	add := func(i string) {
		if i != "" && !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	switch name {
	case "rosenpass":
		for i, a := range args {
			switch {
			case a == "wireguard" && i+1 < len(args):
				add(args[i+1])
			case a == "exchange-config" && i+1 < len(args):
				path := args[i+1]
				if !filepath.IsAbs(path) {
					path = "/proc/" + pid + "/cwd/" + path // Linux: relative to the process's directory
				}
				if b, err := readFile(path); err == nil {
					for _, d := range configDevices(b) {
						add(d)
					}
				}
			}
		}
	case "rp":
		exchange, dev := false, "rosenpass0"
		for i, a := range args {
			if a == "exchange" {
				exchange = true
			}
			if a == "dev" && i+1 < len(args) {
				dev = args[i+1]
			}
		}
		if exchange {
			add(dev)
		}
	}
	sort.Strings(out)
	return out
}

var configDevice = regexp.MustCompile(`^\s*device\s*=\s*"([^"]+)"`)

// configDevices reads the `device = "<dev>"` keys of a rosenpass
// exchange-config file. Comments are dropped; nothing else is interpreted.
func configDevices(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if m := configDevice.FindStringSubmatch(line); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// netbirdStatus reads `netbird status --json`: each peer's WireGuard public
// key and its quantumResistance flag (Rosenpass active for that peer). The
// field names are those of NetBird's client/status package; they have not
// been checked against a live node.
func netbirdStatus(ctx context.Context, run sysrun.Runner) (map[string]bool, string, error) {
	out, exit, err := run.Run(ctx, "netbird", "status", "--json")
	if err != nil {
		return nil, "", err
	}
	if exit != 0 {
		return nil, "", fmt.Errorf("exit %d", exit)
	}
	var st struct {
		QR         bool `json:"quantumResistance"`
		Permissive bool `json:"quantumResistancePermissive"`
		Peers      struct {
			Details []struct {
				PubKey string `json:"publicKey"`
				QR     bool   `json:"quantumResistance"`
			} `json:"details"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, "", fmt.Errorf("not the expected JSON: %v", err)
	}
	peers := map[string]bool{}
	on := 0
	for _, p := range st.Peers.Details {
		if p.PubKey == "" {
			continue
		}
		peers[p.PubKey] = p.QR
		if p.QR {
			on++
		}
	}
	setting := "off"
	if st.QR {
		setting = "on"
		if st.Permissive {
			setting = "on (permissive: peers without it fall back to plain WireGuard)"
		}
	}
	return peers, fmt.Sprintf("NetBird agent: quantum resistance %s; %d of %d peers report Rosenpass active", setting, on, len(peers)), nil
}

// tieOf rates how a PSK exchange on this host is tied to one interface.
func (s pskSources) tieOf(iface string, peers []LivePeer) (tie, string) {
	if who := s.ifaces[iface]; len(who) > 0 {
		return tieLinked, strings.Join(who, ", ") + " feeds " + iface
	}
	for _, p := range peers {
		if _, ok := s.nbPeers[p.PublicKey]; ok && p.Iface == iface {
			return tieLinked, "the NetBird agent lists the peers of " + iface
		}
	}
	switch {
	case !s.running:
		return tieNone, "no rosenpass, rp or netbird process runs on this host"
	case len(s.open) > 0:
		return tieUnproven, strings.Join(s.open, ", ") + " is running, but pqprobe could not tie it to " + iface
	}
	return tieElsewhere, "the rosenpass and NetBird processes on this host feed other interfaces, not " + iface
}

// serves reports whether every interface whose peers have a usable PSK is
// fed by a post-quantum exchange that is tied to it or at least not ruled
// out, with one line per interface.
func (s pskSources) serves(peers []LivePeer) (ok bool, weakest tie, lines []string) {
	byIface := map[string][]LivePeer{}
	var order []string
	for _, p := range peers {
		if !p.HasPSK || p.PSKWeak != "" {
			continue
		}
		if byIface[p.Iface] == nil {
			order = append(order, p.Iface)
		}
		byIface[p.Iface] = append(byIface[p.Iface], p)
	}
	ok, weakest = len(order) > 0, tieLinked
	for _, iface := range order {
		t, line := s.tieOf(iface, byIface[iface])
		lines = append(lines, line)
		if t < weakest {
			weakest = t
		}
		if t < tieUnproven {
			ok = false
		}
	}
	return ok, weakest, lines
}

// result is the WG-ROSENPASS line: what runs and what it feeds.
func (s pskSources) result() (check.Result, bool) {
	if !s.lookedUp {
		return check.Result{}, false
	}
	d := "no rosenpass, rp or netbird process on this host (fine if peers use a static PSK or the PSK exchange runs elsewhere)"
	if len(s.lines) > 0 {
		d = strings.Join(s.lines, "; ")
	}
	return check.Result{ID: "WG-ROSENPASS", Title: "Rosenpass daemon or NetBird agent", Status: check.Info, Detail: d}, true
}

// netbirdPeerResults reports NetBird's per-peer Rosenpass state for the
// peers of the inspected interfaces.
func (s pskSources) netbirdPeerResults(peers []LivePeer) []check.Result {
	var out []check.Result
	for _, p := range peers {
		qr, ok := s.nbPeers[p.PublicKey]
		if !ok {
			continue
		}
		r := check.Result{ID: "WG-NETBIRD-PEER", Subject: p.label(), Title: "Peer " + p.label() + ": NetBird quantum resistance"}
		if qr {
			r.Status, r.Detail = check.Pass, "NetBird reports Rosenpass active for this peer"
		} else {
			r.Status, r.Detail = check.Warn, "NetBird reports no Rosenpass for this peer: the connection runs plain WireGuard "+
				"(the other side does not run it, or permissive mode let the connection fall back)"
			r.Fix = "Enable it on both ends: netbird up --enable-rosenpass (and leave out --rosenpass-permissive once every peer has it)."
		}
		out = append(out, r)
	}
	return out
}
