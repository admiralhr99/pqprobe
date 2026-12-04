package wgcheck

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// LivePeer is one peer line of `wg show ... dump`.
type LivePeer struct {
	Iface     string
	PublicKey string
	PSKHash   string // sha256 prefix of the PSK; the PSK itself is never kept
	HasPSK    bool
	// PSKWeak says why the PSK is not a separate secret (it equals a key);
	// PSKPattern says why it does not look random. Both are empty for a
	// normal key and never contain key material.
	PSKWeak    string
	PSKPattern string
	Endpoint   string
	Handshake  time.Time // zero when no handshake has happened
}

func (p LivePeer) key() string { return p.Iface + "|" + p.PublicKey }

func (p LivePeer) label() string {
	k := p.PublicKey
	if len(k) > 8 {
		k = k[:8]
	}
	return p.Iface + "/" + k
}

// ParseDump parses `wg show <iface|all> dump` output. With all=true every line
// is prefixed by the interface name.
func ParseDump(out []byte, all bool) ([]LivePeer, error) {
	var peers []LivePeer
	ifaceFields, peerFields := 4, 8
	if all {
		ifaceFields, peerFields = 5, 9
	}
	private := map[string][]byte{} // interface -> its private key, to compare PSKs with
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		off, iface := 0, ""
		if all {
			iface, off = f[0], 1
		}
		switch len(f) {
		case ifaceFields:
			if b, err := base64.StdEncoding.DecodeString(f[off]); err == nil {
				private[iface] = b
			}
			continue
		case peerFields:
		default:
			return nil, fmt.Errorf("unexpected dump line with %d fields", len(f))
		}
		p := LivePeer{Iface: iface, PublicKey: f[off], Endpoint: f[off+2]}
		if psk := f[off+1]; psk != "(none)" && psk != "" {
			p.HasPSK = true
			h := sha256.Sum256([]byte(psk))
			p.PSKHash = hex.EncodeToString(h[:4])
			if b, err := base64.StdEncoding.DecodeString(psk); err == nil && len(b) == 32 {
				var pub [][]byte
				if k, err := base64.StdEncoding.DecodeString(p.PublicKey); err == nil {
					pub = append(pub, k)
				}
				p.PSKWeak, p.PSKPattern = pskIssue(b, pub, private[iface])
			}
		}
		if ts, err := strconv.ParseInt(f[off+4], 10, 64); err == nil && ts > 0 {
			p.Handshake = time.Unix(ts, 0)
		}
		peers = append(peers, p)
	}
	return peers, nil
}

// LiveOptions configures Live.
type LiveOptions struct {
	Iface    string        // "" or "all" means every interface
	Watch    time.Duration // sample PSKs for this long to observe rotation
	Interval time.Duration
	Now      func() time.Time
}

// Live inspects running WireGuard interfaces (needs root).
func Live(ctx context.Context, run sysrun.Runner, o LiveOptions) *check.Report {
	iface := o.Iface
	all := iface == "" || iface == "all"
	if all {
		iface = "all"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Interval <= 0 {
		o.Interval = 10 * time.Second
	}
	rep := check.New("wireguard-live", iface)

	sample := func() ([]LivePeer, string, error) {
		out, exit, err := run.Run(ctx, "wg", "show", iface, "dump")
		if err != nil {
			return nil, err.Error(), fmt.Errorf("wg not runnable: %w", err)
		}
		if exit != 0 {
			return nil, strings.TrimSpace(string(out)), fmt.Errorf("wg exited %d", exit)
		}
		p, perr := ParseDump(out, all)
		if !all {
			// The single-interface dump has no interface column.
			for i := range p {
				p[i].Iface = iface
			}
		}
		return p, "", perr
	}

	peers, raw, err := sample()
	if err != nil {
		rep.Add(check.Result{ID: "WG-LIVE", Title: "Read live WireGuard state", Status: check.Unknown,
			Detail: err.Error(), Raw: raw,
			Fix: "Install wireguard-tools and run as root (sudo); on macOS the interface name is the wg-quick config name."})
		return rep
	}
	if len(peers) == 0 {
		rep.Add(check.Result{ID: "WG-LIVE", Title: "Peers", Status: check.Unknown, Detail: "no peers on " + iface})
		return rep
	}

	hashes := map[string]map[string]bool{}
	record := func(ps []LivePeer) {
		for _, p := range ps {
			if hashes[p.key()] == nil {
				hashes[p.key()] = map[string]bool{}
			}
			if p.HasPSK {
				hashes[p.key()][p.PSKHash] = true
			}
		}
	}
	record(peers)

	if o.Watch > 0 {
		deadline := o.Now().Add(o.Watch)
		t := time.NewTicker(o.Interval)
		defer t.Stop()
	loop:
		for o.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				break loop
			case <-t.C:
				if ps, _, err := sample(); err == nil {
					record(ps)
					peers = ps
				}
			}
		}
	}

	withPSK, rotated := 0, 0
	for _, p := range peers {
		res := check.Result{ID: "WG-LIVE-PSK", Subject: p.label(), Title: "Peer " + p.label() + ": pre-shared key active"}
		switch {
		case p.HasPSK && p.PSKWeak != "":
			res.Status, res.Detail, res.Fix = check.Fail, p.PSKWeak, pskFix
		case p.HasPSK:
			withPSK++
			res.Status, res.Detail = check.Pass, "PSK set on the running interface"
		default:
			res.Status, res.Detail, res.Fix = check.Fail, "no PSK on the running interface: classical Curve25519 handshake only", pskFix
		}
		rep.Add(res)
		if p.HasPSK && p.PSKWeak == "" && p.PSKPattern != "" {
			rep.Add(check.Result{ID: "WG-PSK-PATTERN", Subject: p.label(), Title: "Peer " + p.label() + ": PSK pattern",
				Status: check.Warn, Detail: p.PSKPattern, Fix: "Replace it with the output of `wg genpsk` on both ends."})
		}

		hs := check.Result{ID: "WG-LIVE-HANDSHAKE", Subject: p.label(), Title: "Peer " + p.label() + ": handshake"}
		switch {
		case p.Handshake.IsZero():
			hs.Status, hs.Detail = check.Warn, "no handshake yet"
		case o.Now().Sub(p.Handshake) > 3*time.Minute:
			hs.Status, hs.Detail = check.Warn, "last handshake "+o.Now().Sub(p.Handshake).Round(time.Second).String()+" ago (stale)"
		default:
			hs.Status, hs.Detail = check.Pass, "last handshake "+o.Now().Sub(p.Handshake).Round(time.Second).String()+" ago"
		}
		rep.Add(hs)

		if o.Watch > 0 && p.HasPSK && p.PSKWeak == "" {
			n := len(hashes[p.key()])
			rot := check.Result{ID: "WG-LIVE-ROTATION", Subject: p.label(), Title: "Peer " + p.label() + ": PSK rotation"}
			if n > 1 {
				rotated++
				rot.Status, rot.Detail = check.Pass, fmt.Sprintf("%d distinct PSKs seen in %s: rotation observed. Where the new keys come from "+
					"is not visible here: Rosenpass, NetBird's agent and a script that runs `wg set` look the same", n, o.Watch)
			} else {
				rot.Status, rot.Detail = check.Info, fmt.Sprintf("PSK unchanged during the %s watch (static, or the rotation interval was not reached; "+
					"Rosenpass rotates about every 2 minutes)", o.Watch)
				if p.Handshake.IsZero() || o.Now().Sub(p.Handshake) > 3*time.Minute {
					rot.Detail += "; this peer has no recent handshake, and Rosenpass exchanges keys only with a peer it can reach, so bring the peer up and watch again"
				}
			}
			rep.Add(rot)
		}
	}

	daemon := pqDaemons(ctx, run, &rep.Results)

	rep.Posture = livePosture(len(peers), withPSK, rotated, o.Watch > 0, daemon)
	rep.Auth = check.AuthClassical
	rep.Add(curve25519Note())
	rep.SetEvidence(check.EvidenceObserved)
	switch {
	case rep.Posture == check.PosturePartial && withPSK == len(peers) && o.Watch == 0:
		rep.Note("Every peer has a PSK, but without --watch pqprobe cannot see whether it rotates, so the posture is partial (a static PSK has no " +
			"post-quantum forward secrecy). Run with --watch 150s.")
	case rep.Posture == check.PosturePartial && withPSK == len(peers) && rotated == withPSK:
		rep.Note("Every PSK rotated, but no rosenpass or netbird process runs on this host, so the source of the keys is unknown and the posture stays partial.")
	}
	rep.Note("The PSK value is never printed or stored; rotation is detected from a hash prefix.")
	return rep
}

// pqDaemons looks for the processes that feed WireGuard post-quantum PSKs on
// this host: a rosenpass daemon, or a NetBird agent (which runs Rosenpass
// inside itself when started with --enable-rosenpass). It adds an info result
// and reports whether either runs. When pgrep is unavailable nothing is added
// and the answer is false.
func pqDaemons(ctx context.Context, run sysrun.Runner, results *[]check.Result) bool {
	running := func(name string) (bool, bool) {
		_, exit, err := run.Run(ctx, "pgrep", "-x", name)
		if err != nil {
			return false, false
		}
		return exit == 0, true
	}
	rp, okRP := running("rosenpass")
	nb, okNB := running("netbird")
	if !okRP && !okNB {
		return false
	}
	var d string
	switch {
	case rp && nb:
		d = "rosenpass process and NetBird agent running"
	case rp:
		d = "rosenpass process running"
	case nb:
		d = "NetBird agent running; it runs Rosenpass inside the agent only when started with --enable-rosenpass, a setting pqprobe cannot read"
	default:
		d = "no rosenpass process and no NetBird agent on this host (fine if peers use a static PSK or the PSK exchange runs elsewhere)"
	}
	*results = append(*results, check.Result{ID: "WG-ROSENPASS", Title: "Rosenpass daemon or NetBird agent", Status: check.Info, Detail: d})
	return rp || nb
}

// livePosture rates a running interface. pq needs a PSK on every peer, each
// seen to rotate during --watch, and a process on this host that exchanges
// PSKs with a post-quantum KEM; a PSK that was not seen to rotate is static as
// far as pqprobe can tell, which is partial.
func livePosture(peers, withPSK, rotated int, watched, daemon bool) check.Posture {
	switch {
	case withPSK == 0:
		return check.PostureClassical
	case withPSK < peers:
		return check.PosturePartial
	case watched && rotated == withPSK && daemon:
		return check.PosturePQ
	}
	return check.PosturePartial
}
