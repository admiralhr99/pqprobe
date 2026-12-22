package wgcheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// tie says how far a post-quantum PSK exchange on this host is tied to one
// WireGuard peer. Only tieLinked supports a pq rating.
type tie int

const (
	tieNone      tie = iota // no rosenpass, rp or netbird process on this host
	tieDenied               // NetBird manages the peer and reports no post-quantum PSK for it
	tieElsewhere            // such processes run, but none names this peer or its interface
	tieUnproven             // a process runs whose targets could not be read
	tieLinked               // a process names this peer (or every peer of its interface), or NetBird reports a post-quantum PSK for it
)

// feed is what the rosenpass and rp processes say about one interface.
type feed struct {
	who      []string        // the processes that name it
	allPeers bool            // one of them feeds every peer (rp, or a rosenpass entry without a peer key)
	peers    map[string]bool // the WireGuard peer keys they name
}

// target is one interface (and peer, when named) a process feeds.
type target struct{ iface, peer string }

// pskSources is what pqprobe found about the processes that feed WireGuard
// PSKs from a post-quantum key exchange: rosenpass (its command line or its
// exchange-config file names interfaces and peers), rp (its dev option), and
// the NetBird agent (`netbird status --json` names its exchange, ML-KEM or
// Rosenpass, and lists its peers' WireGuard keys with whether a post-quantum
// PSK is established for each).
type pskSources struct {
	lookedUp bool             // pgrep could run
	running  bool             // a rosenpass, rp or netbird process runs
	feeds    map[string]*feed // interface -> what feeds it
	open     []string         // processes whose targets could not be read
	nbPeers  map[string]bool  // NetBird: peer WireGuard key -> post-quantum PSK established for it
	nbMech   string           // NetBird's exchange as netbird status names it, e.g. "ML-KEM permissive"
	lines    []string         // what was found, for the report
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

// ifaceName is what an interface name may look like (Linux: at most 15
// bytes); anything else read from a command line or config is ignored.
var ifaceName = regexp.MustCompile(`^[A-Za-z0-9_.=+-]{1,15}$`)

func validKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

func findPSKSources(ctx context.Context, run sysrun.Runner, readFile func(string) ([]byte, error)) pskSources {
	s := pskSources{feeds: map[string]*feed{}}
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
			var ts []target
			if pid != "" {
				who = fmt.Sprintf("%s (pid %s)", name, pid)
				ts = daemonTargets(name, processArgs(ctx, run, readFile, pid), pid, readFile)
			}
			if len(ts) == 0 {
				s.open = append(s.open, who)
				s.lines = append(s.lines, who+" is running, but the interface it feeds could not be read from its command line or config")
				continue
			}
			var names []string
			for _, t := range ts {
				f := s.feeds[t.iface]
				if f == nil {
					f = &feed{peers: map[string]bool{}}
					s.feeds[t.iface] = f
					names = append(names, t.iface)
				} else if !contains(names, t.iface) {
					names = append(names, t.iface)
				}
				if !contains(f.who, who) {
					f.who = append(f.who, who)
				}
				if t.peer == "" {
					f.allPeers = true
				} else {
					f.peers[t.peer] = true
				}
			}
			s.lines = append(s.lines, who+" feeds "+strings.Join(names, ", "))
		}
	}

	if _, ok := pids("netbird"); ok {
		peers, mech, line, err := netbirdStatus(ctx, run)
		if err != nil {
			s.open = append(s.open, "netbird")
			s.lines = append(s.lines, "NetBird agent is running, but `netbird status --json` could not be read ("+err.Error()+"), so its post-quantum PSK setting is unknown")
		} else {
			s.nbPeers, s.nbMech = peers, mech
			s.lines = append(s.lines, line)
		}
	}
	return s
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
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

// daemonTargets names the interfaces (and peers) a rosenpass or rp process
// feeds. rosenpass: `... wireguard <dev> <peer-key> ...` on the command line,
// or `exchange-config <file>` whose [[peers]] entries carry `device` and
// `peer`. rp: `exchange ... dev <dev>` (default rosenpass0), every peer of it.
// Interface names and keys that do not look like one are ignored.
func daemonTargets(name string, args []string, pid string, readFile func(string) ([]byte, error)) []target {
	var out []target
	add := func(t target) {
		if !ifaceName.MatchString(t.iface) || (t.peer != "" && !validKey(t.peer)) {
			return
		}
		for _, o := range out {
			if o == t {
				return
			}
		}
		out = append(out, t)
	}
	switch name {
	case "rosenpass":
		for i, a := range args {
			switch {
			case a == "wireguard" && i+2 < len(args):
				add(target{args[i+1], args[i+2]})
			case a == "exchange-config" && i+1 < len(args):
				path := args[i+1]
				if !filepath.IsAbs(path) {
					path = "/proc/" + pid + "/cwd/" + path // Linux: relative to the process's directory
				}
				if b, err := readFile(path); err == nil {
					for _, t := range configTargets(b) {
						add(t)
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
			add(target{iface: dev})
		}
	}
	return out
}

var configKey = regexp.MustCompile(`^\s*(device|peer)\s*=\s*"([^"]+)"`)

// configTargets reads the [[peers]] entries of a rosenpass exchange-config
// file: each entry's `device` and `peer` (WireGuard public key). Comments are
// dropped; nothing else is interpreted.
func configTargets(b []byte) []target {
	var out []target
	var cur *target
	flush := func() {
		if cur != nil && cur.iface != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		t := strings.TrimSpace(line)
		switch {
		case t == "[[peers]]":
			flush()
			cur = &target{}
		case strings.HasPrefix(t, "[peers."):
			// a sub-table of the current entry
		case strings.HasPrefix(t, "["):
			flush()
		default:
			if m := configKey.FindStringSubmatch(line); m != nil && cur != nil {
				if m[1] == "device" {
					cur.iface = m[2]
				} else {
					cur.peer = m[2]
				}
			}
		}
	}
	flush()
	return out
}

// netbirdStatus reads `netbird status --json`: the agent's post-quantum PSK
// exchange and, per peer, its WireGuard public key and whether a post-quantum
// PSK is established for it. The field names follow the json tags of
// NetBird's client/status package: quantumResistance and
// quantumResistancePermissive (Rosenpass, the only exchange before 0.85),
// mlkemEnabled and mlkemStrict (the built-in X25519 + ML-KEM-1024 exchange,
// 0.85 and later), and peers.details[].publicKey and .quantumResistance (true
// when that peer's tunnel has a PSK from either exchange). An older agent
// leaves the mlkem fields out, which reads as ML-KEM off. Checked against the
// NetBird 0.85 source; not yet read from a live node.
func netbirdStatus(ctx context.Context, run sysrun.Runner) (map[string]bool, string, string, error) {
	out, exit, err := run.Run(ctx, "netbird", "status", "--json")
	if err != nil {
		return nil, "", "", err
	}
	if exit != 0 {
		return nil, "", "", fmt.Errorf("exit %d", exit)
	}
	var st struct {
		Rosenpass   bool `json:"quantumResistance"`
		Permissive  bool `json:"quantumResistancePermissive"`
		MLKEM       bool `json:"mlkemEnabled"`
		MLKEMStrict bool `json:"mlkemStrict"`
		Peers       struct {
			Details []struct {
				PubKey string `json:"publicKey"`
				QR     bool   `json:"quantumResistance"`
			} `json:"details"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, "", "", fmt.Errorf("not the expected JSON: %v", err)
	}
	peers := map[string]bool{}
	on := 0
	for _, p := range st.Peers.Details {
		if !validKey(p.PubKey) {
			continue
		}
		peers[p.PubKey] = p.QR
		if p.QR {
			on++
		}
	}
	mech := netbirdMechanism(st.Rosenpass, st.Permissive, st.MLKEM, st.MLKEMStrict)
	setting := mech
	switch mech {
	case "none":
		setting = "off"
	case "ML-KEM permissive", "Rosenpass permissive":
		setting += " (peers without it fall back to plain WireGuard)"
	}
	if strings.HasPrefix(mech, "Rosenpass") {
		setting += ", deprecated since NetBird 0.85 in favour of ML-KEM"
	}
	return peers, mech, fmt.Sprintf("NetBird agent: post-quantum PSK exchange %s; %d of %d peers report a post-quantum PSK", setting, on, len(peers)), nil
}

// netbirdMechanism names the agent's exchange the way `netbird status` does.
// ML-KEM wins when both are set, as it does in the agent.
func netbirdMechanism(rosenpass, permissive, mlkem, strict bool) string {
	switch {
	case mlkem && strict:
		return "ML-KEM strict"
	case mlkem:
		return "ML-KEM permissive"
	case rosenpass && !permissive:
		return "Rosenpass strict"
	case rosenpass:
		return "Rosenpass permissive"
	}
	return "none"
}

// netbirdKind is the exchange behind NetBird's per-peer flag: ML-KEM or
// Rosenpass.
func netbirdKind(mech string) string {
	if k, _, ok := strings.Cut(mech, " "); ok {
		return k
	}
	return "exchange not reported"
}

// netbirdNoPSK says why NetBird reports no post-quantum PSK for a peer, for
// the agent's mode.
func netbirdNoPSK(mech string) string {
	switch mech {
	case "ML-KEM strict":
		return "strict mode holds this peer's traffic until the exchange completes, so it has not finished or the other side does not run ML-KEM"
	case "ML-KEM permissive":
		return "the exchange has not converged yet, or the other side does not run ML-KEM, and permissive mode lets the connection run plain WireGuard"
	case "Rosenpass strict":
		return "the other side does not run Rosenpass, and without permissive mode the connection does not work"
	case "Rosenpass permissive":
		return "the other side does not run Rosenpass, and permissive mode let the connection fall back to plain WireGuard"
	}
	return "this agent runs no post-quantum PSK exchange, so the connection is plain WireGuard"
}

// netbirdFix is the fix on every NetBird peer warning.
const netbirdFix = "On NetBird 0.85 or later, on both ends: netbird down, then netbird up --enable-pq-mlkem " +
	"(or choose Post-Quantum Key Exchange under Settings > Clients in the dashboard); add --pq-mlkem-strict once every peer has it. " +
	"Rosenpass (--enable-rosenpass) is deprecated."

// peerTie rates how a PSK exchange on this host is tied to one peer.
func (s pskSources) peerTie(p LivePeer) (tie, string) {
	if qr, ok := s.nbPeers[p.PublicKey]; ok {
		if qr {
			return tieLinked, "NetBird reports a post-quantum PSK (" + netbirdKind(s.nbMech) + ") for " + p.label()
		}
		return tieDenied, "NetBird reports no post-quantum PSK for " + p.label()
	}
	if f := s.feeds[p.Iface]; f != nil {
		if f.allPeers || f.peers[p.PublicKey] {
			return tieLinked, strings.Join(f.who, ", ") + " feeds " + p.Iface
		}
		return tieElsewhere, strings.Join(f.who, ", ") + " feeds " + p.Iface + " but names other peers than " + p.label()
	}
	switch {
	case !s.running:
		return tieNone, "no rosenpass, rp or netbird process runs on this host"
	case len(s.open) > 0:
		return tieUnproven, strings.Join(s.open, ", ") + " is running, but pqprobe could not tie it to " + p.Iface
	}
	return tieElsewhere, "the rosenpass and NetBird processes on this host feed other interfaces, not " + p.Iface
}

// serves reports whether every peer with a usable PSK is tied to a
// post-quantum PSK exchange on this host, the weakest tie found, and one
// line per distinct finding.
func (s pskSources) serves(peers []LivePeer) (ok bool, weakest tie, lines []string) {
	weakest = tieLinked
	n := 0
	for _, p := range peers {
		if !p.HasPSK || p.PSKWeak != "" {
			continue
		}
		n++
		t, line := s.peerTie(p)
		if !contains(lines, line) {
			lines = append(lines, line)
		}
		if t < weakest {
			weakest = t
		}
	}
	return n > 0 && weakest == tieLinked, weakest, lines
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

// netbirdPeerResults reports, for the peers of the inspected interfaces,
// whether NetBird has a post-quantum PSK for each.
func (s pskSources) netbirdPeerResults(peers []LivePeer) []check.Result {
	var out []check.Result
	for _, p := range peers {
		qr, ok := s.nbPeers[p.PublicKey]
		if !ok {
			continue
		}
		r := check.Result{ID: "WG-NETBIRD-PEER", Subject: p.label(), Title: "Peer " + p.label() + ": NetBird quantum resistance"}
		if qr {
			r.Status, r.Detail = check.Pass, "NetBird reports a post-quantum PSK for this peer ("+netbirdKind(s.nbMech)+")"
		} else {
			r.Status, r.Detail = check.Warn, "NetBird reports no post-quantum PSK for this peer: "+netbirdNoPSK(s.nbMech)
			r.Fix = netbirdFix
		}
		out = append(out, r)
	}
	return out
}
