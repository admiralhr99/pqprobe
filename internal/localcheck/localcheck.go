// Package localcheck inspects the local machine: the SSH client's key-exchange
// configuration, tool versions that gate PQ defaults, and Tailscale's hybrid
// handshake label.
package localcheck

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// Run executes every local check. sshHost selects the `ssh -G` host entry.
func Run(ctx context.Context, run sysrun.Runner, sshHost string) []*check.Report {
	reps := []*check.Report{
		SSHClient(ctx, run, sshHost),
		Versions(ctx, run),
		Tailscale(ctx, run),
	}
	for _, r := range reps {
		r.SetEvidence(check.EvidenceObserved)
	}
	return reps
}

func lines(out []byte) []string { return strings.Split(strings.TrimSpace(string(out)), "\n") }

// tailscaleAppCLI is where the macOS Tailscale app keeps its command-line
// client; it is on PATH only if the user linked it there.
const tailscaleAppCLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"

// isMac reports whether `uname -s` says Darwin. It goes through the Runner so
// tests can pick the platform; a missing or failing uname means "not macOS".
func isMac(ctx context.Context, run sysrun.Runner) bool {
	out, exit, err := run.Run(ctx, "uname", "-s")
	return err == nil && exit == 0 && strings.TrimSpace(string(out)) == "Darwin"
}

// tailscaleCLI runs the tailscale client. On macOS it falls back to the CLI
// inside the app bundle when `tailscale` is not on PATH.
func tailscaleCLI(ctx context.Context, run sysrun.Runner, args ...string) ([]byte, int, error) {
	out, exit, err := run.Run(ctx, "tailscale", args...)
	if notFoundish(exit, err) && isMac(ctx, run) {
		if out2, exit2, err2 := run.Run(ctx, tailscaleAppCLI, args...); !notFoundish(exit2, err2) {
			return out2, exit2, err2
		}
	}
	return out, exit, err
}

// bestPQKex picks the hybrid to recommend from what this ssh build supports:
// the X25519 ML-KEM hybrid first, then sntrup761, then whatever else is listed.
func bestPQKex(supported []string) string {
	for _, want := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"} {
		for _, s := range supported {
			if s == want {
				return want
			}
		}
	}
	if len(supported) > 0 {
		return supported[0]
	}
	return "mlkem768x25519-sha256"
}

// kexFix tells how to get a hybrid to the front of the effective list. ssh
// keeps the FIRST KexAlgorithms value it finds, so a second line added below an
// existing one changes nothing; the ^ form moves a method to the front of the
// build's default list instead of replacing the list. On macOS the system's
// line sits in /etc/ssh/crypto.conf, included from ssh_config.d/100-macos.conf.
func kexFix(best string, excluded, mac bool) string {
	s := "Put a hybrid first in the KexAlgorithms line that applies to this host:\n" +
		"    KexAlgorithms " + best + ",<the methods you already list>\n" +
		"To keep this build's default list and only move the hybrid to the front, use the ^ form:\n" +
		"    KexAlgorithms ^" + best + "\n" +
		"ssh uses the first KexAlgorithms value it finds, so edit the existing line instead of adding another one below it.\n" +
		"Find the line: grep -n -i kexalgorithms ~/.ssh/config /etc/ssh/ssh_config /etc/ssh/ssh_config.d/* /etc/ssh/crypto.conf 2>/dev/null\n"
	if mac {
		s += "macOS: /etc/ssh/ssh_config.d/100-macos.conf includes /etc/ssh/crypto.conf (a link into /etc/ssh/crypto/), whose KexAlgorithms ^ line puts a classical method first. " +
			"~/.ssh/config is read before it, so put this at the top of ~/.ssh/config, before any Host line:\n" +
			"    KexAlgorithms ^" + best + "\n"
	}
	if excluded {
		s += "Or delete the override and check what the default gives.\n"
	}
	return s + "Check the result: ssh -G <host> | grep -i '^kexalgorithms'"
}

// upgradeSSHFix is the fix for an ssh client without (or with too old) hybrid
// KEX. Apple's ssh cannot be upgraded on its own, so macOS gets the Homebrew route.
func upgradeSSHFix(mac bool) string {
	s := "Upgrade OpenSSH: 9.0 made sntrup761x25519 the default, 9.9 added mlkem768x25519 and 10.0 made it the first default."
	if mac {
		s += " macOS ships its own OpenSSH that cannot be upgraded separately: update macOS, or install one with Homebrew (brew install openssh) and put `$(brew --prefix)/bin` before /usr/bin in PATH (check with: which -a ssh)."
	}
	return s
}

// SSHClient checks the local ssh client's PQ support and effective preference.
func SSHClient(ctx context.Context, run sysrun.Runner, host string) *check.Report {
	if host == "" {
		host = "pqprobe.invalid"
	}
	rep := check.New("ssh-client", host)

	kexOut, exit, err := run.Run(ctx, "ssh", "-Q", "kex")
	if err != nil || exit != 0 {
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-SUPPORT", Title: "ssh client PQ KEX support", Status: check.Unknown,
			Detail: "could not run `ssh -Q kex`", Raw: strings.TrimSpace(string(kexOut))})
		return rep
	}
	var supported []string
	for _, l := range lines(kexOut) {
		if sshprobe.IsPQKex(l) {
			supported = append(supported, strings.TrimSpace(l))
		}
	}
	if len(supported) == 0 {
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-SUPPORT", Title: "ssh client PQ KEX support", Status: check.Fail,
			Detail: "this ssh build has no ML-KEM/sntrup hybrid", Fix: upgradeSSHFix(isMac(ctx, run))})
		rep.Posture = check.PostureClassical
		return rep
	}
	rep.Add(check.Result{ID: "SSH-CLIENT-KEX-SUPPORT", Title: "ssh client PQ KEX support", Status: check.Pass,
		Detail: strings.Join(supported, ", ")})

	gOut, exit, err := run.Run(ctx, "ssh", "-G", host)
	if err != nil || exit != 0 {
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-PREFERRED", Title: "Effective KexAlgorithms", Status: check.Unknown,
			Detail: "could not run `ssh -G`", Raw: strings.TrimSpace(string(gOut))})
		rep.Posture = check.PostureUnknown
		return rep
	}
	var eff []string
	for _, l := range lines(gOut) {
		if k, v, ok := strings.Cut(l, " "); ok && strings.ToLower(k) == "kexalgorithms" {
			eff = eff[:0]
			for _, m := range strings.Split(strings.TrimSpace(v), ",") {
				if m = strings.TrimSpace(m); m != "" {
					eff = append(eff, m)
				}
			}
		}
	}
	if len(eff) == 0 {
		// Nothing was read, so nothing can be concluded: unknown, never a failure.
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-PREFERRED", Title: "Effective KexAlgorithms", Status: check.Unknown,
			Detail: "`ssh -G` printed no kexalgorithms line", Raw: strings.TrimSpace(string(gOut))})
		rep.Posture = check.PostureUnknown
		return rep
	}
	first := eff[0]
	pos := -1 // index of the first PQ method in the effective list
	for i, k := range eff {
		if sshprobe.IsPQKex(k) {
			pos = i
			break
		}
	}
	best := bestPQKex(supported)
	switch {
	case pos == 0:
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-PREFERRED", Title: "Effective KexAlgorithms prefer PQ", Status: check.Pass, Detail: "first: " + first})
		rep.Posture = check.PosturePQ
	case pos > 0:
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-PREFERRED", Title: "Effective KexAlgorithms prefer PQ", Status: check.Warn,
			Detail: "PQ is allowed but first is " + first + " (the first PQ method is #" + strconv.Itoa(pos+1) + " of " + strconv.Itoa(len(eff)) + ")",
			Fix:    kexFix(best, false, isMac(ctx, run))})
		rep.Posture = check.PosturePartial
	default:
		rep.Add(check.Result{ID: "SSH-CLIENT-KEX-PREFERRED", Title: "Effective KexAlgorithms prefer PQ", Status: check.Fail,
			Detail: "configuration excludes every PQ hybrid", Fix: kexFix(best, true, isMac(ctx, run))})
		rep.Posture = check.PostureClassical
	}

	if keyOut, _, err := run.Run(ctx, "ssh", "-Q", "key"); err == nil {
		var pk []string
		for _, l := range lines(keyOut) {
			if sshprobe.IsPQHostKey(l) && !strings.Contains(l, "-cert-") {
				pk = append(pk, strings.TrimSpace(l))
			}
		}
		st, d := check.Info, "no PQ signature key types in this ssh build"
		if len(pk) > 0 {
			d = strings.Join(pk, ", ")
			if sshprobe.IsExperimentalPQHostKey(pk[0]) {
				st, d = check.Warn, d+" (experimental pre-10.6 name; keys must be regenerated after upgrading to OpenSSH >= 10.6)"
			}
		}
		rep.Add(check.Result{ID: "SSH-CLIENT-KEYTYPE-PQ", Title: "PQ signature key types (informational)", Status: st, Detail: d})
	}
	return rep
}

var (
	reOpenSSH   = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)
	reOpenSSL   = regexp.MustCompile(`(OpenSSL|LibreSSL)\s+(\d+)\.(\d+)`)
	reGo        = regexp.MustCompile(`go(\d+)\.(\d+)`)
	reSemver    = regexp.MustCompile(`(\d+)\.(\d+)\.?(\d+)?`)
	atoiOrZero  = func(s string) int { n, _ := strconv.Atoi(s); return n }
	notFoundish = func(exit int, err error) bool { return err != nil || exit == 127 }
)

func ge(maj, min, wantMaj, wantMin int) bool {
	return maj > wantMaj || (maj == wantMaj && min >= wantMin)
}

// ge3 is ge with a patch level, for releases that matter down to the patch.
func ge3(maj, min, patch, wantMaj, wantMin, wantPatch int) bool {
	if maj != wantMaj {
		return maj > wantMaj
	}
	if min != wantMin {
		return min > wantMin
	}
	return patch >= wantPatch
}

// openSSLFix is the fix for an openssl CLI that cannot do hybrid groups.
func openSSLFix(mac bool) string {
	s := "Use OpenSSL >= 3.5 for tooling that must negotiate PQ."
	if mac {
		s += " macOS: brew install openssl@3, then run it by its full path or put `$(brew --prefix openssl@3)/bin` before /usr/bin in PATH (the system openssl is LibreSSL)."
	}
	return s
}

// Versions compares installed tool versions against the releases that gate PQ defaults.
func Versions(ctx context.Context, run sysrun.Runner) *check.Report {
	rep := check.New("local-versions", "this machine")
	mac := isMac(ctx, run)

	if out, exit, err := run.Run(ctx, "ssh", "-V"); !notFoundish(exit, err) {
		if m := reOpenSSH.FindStringSubmatch(string(out)); m != nil {
			maj, min := atoiOrZero(m[1]), atoiOrZero(m[2])
			r := check.Result{ID: "LOCAL-OPENSSH", Title: "OpenSSH client", Detail: m[0]}
			switch {
			case ge(maj, min, 10, 0):
				r.Status, r.Detail = check.Pass, m[0]+": ML-KEM hybrid is default"
			case ge(maj, min, 9, 0):
				r.Status, r.Detail = check.Pass, m[0]+": sntrup761x25519 hybrid is default (ML-KEM hybrid needs >= 10.0 as default)"
			default:
				r.Status, r.Detail, r.Fix = check.Fail, m[0]+": predates hybrid KEX defaults", upgradeSSHFix(mac)
			}
			rep.Add(r)
		}
	}
	if out, exit, err := run.Run(ctx, "openssl", "version"); !notFoundish(exit, err) {
		if m := reOpenSSL.FindStringSubmatch(string(out)); m != nil {
			maj, min := atoiOrZero(m[2]), atoiOrZero(m[3])
			r := check.Result{ID: "LOCAL-OPENSSL", Title: "openssl CLI", Detail: strings.TrimSpace(string(out))}
			switch {
			case m[1] == "LibreSSL" && ge(maj, min, 4, 3):
				// The 4.3.2 release notes (first stable 4.3 release) list a TLS key share for X25519MLKEM768; not exercised here.
				r.Status = check.Info
				r.Detail += ": LibreSSL 4.3 added the X25519MLKEM768 key share to TLS (per its release notes; not verified here)"
			case m[1] == "LibreSSL":
				r.Status, r.Fix = check.Warn, openSSLFix(mac)
				r.Detail = strings.TrimSpace(string(out)) + ": no ML-KEM hybrid groups before LibreSSL 4.3; use OpenSSL >= 3.5 for tooling that must negotiate PQ"
			case ge(maj, min, 3, 5):
				r.Status = check.Pass
				r.Detail += ": X25519MLKEM768 default"
			default:
				r.Status, r.Fix = check.Fail, openSSLFix(mac)
				r.Detail += ": no ML-KEM hybrid by default"
			}
			rep.Add(r)
		}
	}
	if out, exit, err := run.Run(ctx, "go", "version"); !notFoundish(exit, err) {
		if m := reGo.FindStringSubmatch(string(out)); m != nil {
			r := check.Result{ID: "LOCAL-GO", Title: "Go toolchain", Detail: strings.TrimSpace(string(out))}
			if ge(atoiOrZero(m[1]), atoiOrZero(m[2]), 1, 24) {
				r.Status = check.Pass
				r.Detail += ": crypto/tls offers X25519MLKEM768 by default"
			} else {
				r.Status, r.Fix = check.Fail, "Use Go >= 1.24 so built binaries negotiate X25519MLKEM768."
			}
			rep.Add(r)
		}
	}
	if out, exit, err := tailscaleCLI(ctx, run, "version"); !notFoundish(exit, err) {
		if m := reSemver.FindStringSubmatch(string(out)); m != nil {
			r := check.Result{ID: "LOCAL-TAILSCALE", Title: "Tailscale client", Detail: "v" + m[0]}
			if ge3(atoiOrZero(m[1]), atoiOrZero(m[2]), atoiOrZero(m[3]), 1, 106, 3) {
				r.Status = check.Pass
				r.Detail += ": ML-KEM-768 in WireGuard handshakes (peers must also be >= 1.106.3)"
			} else {
				r.Status, r.Fix = check.Warn, "Upgrade to Tailscale >= 1.106.3 (1.106.0 to 1.106.2 were test releases) for hybrid PQ handshakes; 1.106.4 adds the per-peer protocol label that `pqprobe local` reads, and 1.106.6 keeps it after a session ends."
			}
			rep.Add(r)
		}
	}
	if out := openvpnVersion(ctx, run); out != nil {
		if r, ok := openvpnResult(out); ok {
			rep.Add(r)
		}
	}
	for _, t := range []struct{ id, bin, arg string }{{"LOCAL-WG", "wg", "--version"}, {"LOCAL-ROSENPASS", "rosenpass", "--version"}} {
		if out, exit, err := run.Run(ctx, t.bin, t.arg); !notFoundish(exit, err) && exit == 0 {
			rep.Add(check.Result{ID: t.id, Title: t.bin, Status: check.Info, Detail: strings.TrimSpace(string(out))})
		}
	}
	rep.Posture = check.PostureUnknown
	pass, fail := 0, 0
	for _, r := range rep.Results {
		switch r.Status {
		case check.Pass:
			pass++
		case check.Fail, check.Warn:
			fail++ // warn means "present but not PQ-capable", so it counts against the posture
		}
	}
	switch {
	case fail == 0 && pass > 0:
		rep.Posture = check.PosturePQ
	case fail > 0 && pass > 0:
		rep.Posture = check.PosturePartial
	case fail > 0:
		rep.Posture = check.PostureClassical
	}
	return rep
}

// Tailscale reads each peer's WireGuard protocol label from `tailscale status
// --json`: LastProtocol (1.106.6 and later, kept after a session ends), else
// Protocol (1.106.4 and later, set only while a session is up), the order
// `tailscale status` itself uses; wg-v1-ts-pqh-v1 is the ML-KEM-768 hybrid.
// The names follow Tailscale's ipn/ipnstate package (experimental: not yet
// read from a live node with a hybrid session). On macOS the CLI inside the
// app bundle is used when `tailscale` is not on PATH.
func Tailscale(ctx context.Context, run sysrun.Runner) *check.Report {
	rep := check.New("tailscale", "tailscale status --json")
	out, exit, err := tailscaleCLI(ctx, run, "status", "--json")
	if err != nil || exit == 127 {
		rep.Posture = check.PostureUnknown
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Info, Detail: "tailscale not installed"})
		return rep
	}
	if exit != 0 {
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Info,
			Detail: "tailscale not running or not logged in", Raw: strings.TrimSpace(string(out))})
		return rep
	}
	var doc any
	if err := json.Unmarshal(out, &doc); err != nil {
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Unknown, Detail: "unparseable status JSON", Raw: err.Error()})
		return rep
	}
	// Tailscale's ML-KEM step covers key exchange only; node keys stay Curve25519.
	rep.Auth = check.AuthClassical
	hybrid, other, classicalPeers, offline := tailscaleProtocols(doc)
	offlineNote := ""
	if offline > 0 {
		offlineNote = "; " + strconv.Itoa(offline) + " offline peer(s) not rated (their label is not current)"
	}
	switch {
	case hybrid > 0 && other == 0:
		rep.Posture = check.PosturePQ
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Pass,
			Detail: strconv.Itoa(hybrid) + " connection(s) report a pqh protocol (ML-KEM-768)" + offlineNote, Evidence: check.EvidenceObserved})
	case hybrid > 0:
		rep.Posture = check.PosturePartial
		d := strconv.Itoa(hybrid) + " hybrid, " + strconv.Itoa(other) + " classical connection(s)"
		if len(classicalPeers) > 0 {
			d += "; classical (fell back to the standard WireGuard handshake): " + strings.Join(classicalPeers, ", ")
		}
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Warn,
			Detail: d + offlineNote, Fix: "Upgrade the remaining peers to Tailscale >= 1.106.3.", Evidence: check.EvidenceObserved})
	case other > 0:
		rep.Posture = check.PostureClassical
		d := strconv.Itoa(other) + " connection(s) report a protocol label, none of them hybrid (pqh)"
		if len(classicalPeers) > 0 {
			d += ": " + strings.Join(classicalPeers, ", ")
		}
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Warn,
			Detail: d + offlineNote, Fix: "Tailscale >= 1.106.3 on both ends of each connection.", Evidence: check.EvidenceObserved})
	default:
		rep.Add(check.Result{ID: "TS-PROTOCOL", Title: "Tailscale hybrid-PQ handshakes (experimental)", Status: check.Info,
			Detail: "no WireGuard protocol label on an online peer: Protocol is set while a session is up (Tailscale >= 1.106.4) and LastProtocol keeps the last one (>= 1.106.6); a peer with no session since tailscaled started has neither" + offlineNote})
	}
	return rep
}

// maxNamedPeers bounds how many classical peers a detail names.
const maxNamedPeers = 10

// tailscaleProtocols counts hybrid and classical connections from the status
// JSON. Peers under "Peer" are named (HostName, else DNSName) with the label
// they report, so a fallback can be traced to a node; a peer marked
// "Online": false is counted apart and not rated, since its label is not
// current. A Protocol value elsewhere in the document is counted without a
// name.
// peerProtocol is a peer's WireGuard protocol label: LastProtocol, which
// outlives the session, else Protocol, the current session's.
func peerProtocol(p map[string]any) string {
	for _, k := range []string{"LastProtocol", "Protocol"} {
		if v, ok := p[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func tailscaleProtocols(doc any) (hybrid, other int, classical []string, offline int) {
	named := false
	if m, ok := doc.(map[string]any); ok {
		if peers, ok := m["Peer"].(map[string]any); ok {
			keys := make([]string, 0, len(peers))
			for k := range peers {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p, ok := peers[k].(map[string]any)
				if !ok {
					continue
				}
				proto := peerProtocol(p)
				if proto == "" {
					continue
				}
				named = true
				if on, ok := p["Online"].(bool); ok && !on {
					offline++
					continue
				}
				if strings.Contains(proto, "pqh") {
					hybrid++
					continue
				}
				other++
				name, _ := p["HostName"].(string)
				if name == "" {
					name, _ = p["DNSName"].(string)
				}
				if name == "" {
					name = k
				}
				if len(classical) < maxNamedPeers {
					classical = append(classical, name+" ("+proto+")")
				}
			}
		}
	}
	if named {
		return hybrid, other, classical, offline
	}
	var protos []string
	collect(doc, "Protocol", &protos)
	for _, p := range protos {
		if strings.Contains(p, "pqh") {
			hybrid++
		} else if p != "" {
			other++
		}
	}
	return hybrid, other, nil, 0
}

func collect(v any, key string, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if k == key {
				if s, ok := val.(string); ok {
					*out = append(*out, s)
				}
			}
			collect(val, key, out)
		}
	case []any:
		for _, e := range t {
			collect(e, key, out)
		}
	}
}
