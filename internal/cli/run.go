package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/input"
	"github.com/admiralhr99/pqprobe/internal/openvpn"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/starttls"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

const (
	// defaultTimeout is the per-handshake timeout when --timeout is not given.
	defaultTimeout = 8 * time.Second
	// startTLSTimeout is the default for STARTTLS targets: mail servers delay
	// their greeting on purpose, and the clock also covers the plaintext dialogue.
	startTLSTimeout = 15 * time.Second
	// maxIPsPerHost bounds --all-ips on a name that resolves to a large pool.
	maxIPsPerHost = 32
	// maxSkippedShown is how many Nmap ports pqprobe cannot probe are listed.
	maxSkippedShown = 10
)

// resolver is the part of net.Resolver that --all-ips uses.
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (a *app) lookup() resolver {
	if a.resolver != nil {
		return a.resolver
	}
	return net.DefaultResolver
}

func (a *app) stdinReader() io.Reader {
	if a.stdin != nil {
		return a.stdin
	}
	return os.Stdin
}

func (a *app) stderr() io.Writer {
	if a.errw != nil {
		return a.errw
	}
	return os.Stderr
}

func (a *app) timeout() time.Duration {
	if a.o.timeout > 0 {
		return a.o.timeout
	}
	return defaultTimeout
}

// timeoutFor is the per-handshake timeout of a target: a --timeout the user set
// applies everywhere, otherwise STARTTLS targets get a longer default.
func (a *app) timeoutFor(viaStartTLS bool) time.Duration {
	if viaStartTLS && !a.o.timeoutSet {
		return startTLSTimeout
	}
	return a.timeout()
}

// checkHelo rejects a --helo that cannot be an SMTP EHLO name.
func (a *app) checkHelo() error {
	if a.o.helo != "" && !starttls.ValidHelo(a.o.helo) {
		return fmt.Errorf("--helo %q: want printable ASCII without spaces", a.o.helo)
	}
	return nil
}

// protocolList is the STARTTLS protocols as the flag help lists them.
func protocolList() string {
	var names []string
	for _, p := range starttls.Protocols() {
		names = append(names, string(p))
	}
	return strings.Join(names, "|")
}

// startTLSFlag parses --starttls; the empty string means TLS from the first byte.
func (a *app) startTLSFlag() (starttls.Protocol, error) {
	if a.o.starttls == "" {
		return "", nil
	}
	p, err := starttls.Parse(a.o.starttls)
	if err != nil {
		return "", fmt.Errorf("--starttls: %w", err)
	}
	return p, nil
}

// tlsTargets turns the arguments of `pqprobe tls` into targets. Without
// --starttls the port defaults to 443; with it, to the protocol's own port.
func (a *app) tlsTargets(args []string) ([]input.Target, error) {
	proto, err := a.startTLSFlag()
	if err != nil {
		return nil, err
	}
	if err := a.checkHelo(); err != nil {
		return nil, err
	}
	port, svc := 443, input.ServiceTLS
	if proto != "" {
		port, svc = proto.DefaultPort(), string(proto)
	}
	return splitTargets(args, port, svc)
}

// splitTargets parses host[:port] arguments for a fixed service.
func splitTargets(args []string, defPort int, svc string) ([]input.Target, error) {
	ts := make([]input.Target, 0, len(args))
	for _, s := range args {
		host, port, err := dial.SplitHostPort(s, defPort)
		if err != nil {
			return nil, err
		}
		ts = append(ts, input.Target{Host: host, Port: port, Service: svc})
	}
	return ts, nil
}

// collectTargets gathers the targets of `pqprobe scan`: the arguments, then the
// -i file, then the Nmap file, without repeats.
func (a *app) collectTargets(args []string) ([]input.Target, error) {
	if err := a.checkHelo(); err != nil {
		return nil, err
	}
	if a.o.inputFile == "-" && a.o.nmapFile == "-" {
		return nil, errors.New("-i - and --nmap - both read stdin: give one of them a file")
	}
	var ts []input.Target
	for _, s := range args {
		t, err := input.ParseTarget(s)
		if err != nil {
			return nil, err
		}
		ts = append(ts, t)
	}
	if a.o.inputFile != "" {
		list, err := input.ReadFile(a.o.inputFile, a.stdinReader())
		if err != nil {
			return nil, err
		}
		ts = append(ts, list...)
	}
	if a.o.nmapFile != "" {
		res, err := input.ReadNmap(a.o.nmapFile, a.stdinReader())
		if err != nil {
			return nil, err
		}
		a.reportNmap(res)
		ts = append(ts, res.Targets...)
	}
	ts = input.Dedupe(ts)
	if len(ts) == 0 {
		return nil, errors.New("no targets: give them as arguments, with -i FILE or with --nmap FILE")
	}
	return ts, nil
}

// reportNmap tells on stderr what the Nmap file contributed, including the open
// ports that were left out, so a gap in coverage is visible.
func (a *app) reportNmap(res *input.NmapResult) {
	w := a.stderr()
	fmt.Fprintf(w, "nmap: %d hosts up, %d open TCP ports, %d probeable targets, %d ports skipped\n",
		res.Hosts, res.Open, len(res.Targets), len(res.Skipped))
	if len(res.Skipped) == 0 {
		return
	}
	shown := res.Skipped
	if !a.o.verbose && len(shown) > maxSkippedShown {
		shown = shown[:maxSkippedShown]
	}
	for _, s := range shown {
		fmt.Fprintf(w, "nmap: skipped %s: not a TLS, STARTTLS or SSH service\n", s)
	}
	if len(shown) < len(res.Skipped) {
		fmt.Fprintf(w, "nmap: %d more skipped, -v lists them\n", len(res.Skipped)-len(shown))
	}
}

// expand replaces each target that names a host by one target per address the
// name resolves to (--all-ips). A target that already has an address, or whose
// host is an address, is left alone. So is a name that does not resolve: it is
// probed by name, so a DNS failure shows up as an unknown posture instead of
// silently removing the host from the scan.
func (a *app) expand(ctx context.Context, ts []input.Target) []input.Target {
	if dial.Proxied(a.o.socks5) && len(ts) > 0 {
		a.log.Warn().Msg("--all-ips resolves names with the local resolver: DNS does not go through the proxy")
	}
	cache := map[string][]netip.Addr{}
	var out []input.Target
	for _, t := range ts {
		if t.IP != "" || net.ParseIP(t.Host) != nil {
			out = append(out, t)
			continue
		}
		addrs, seen := cache[t.Host]
		if !seen {
			addrs = a.resolve(ctx, t.Host)
			cache[t.Host] = addrs
		}
		if len(addrs) == 0 {
			out = append(out, t)
			continue
		}
		for _, ad := range addrs {
			n := t
			n.IP = ad.String()
			out = append(out, n)
		}
	}
	return input.Dedupe(out)
}

// resolve returns the usable addresses of host, IPv4 first, at most
// maxIPsPerHost of them; nil when the lookup fails or yields nothing usable.
func (a *app) resolve(ctx context.Context, host string) []netip.Addr {
	lctx, cancel := context.WithTimeout(ctx, a.timeout())
	defer cancel()
	raw, err := a.lookup().LookupNetIP(lctx, "ip", host)
	if err != nil {
		a.log.Warn().Err(err).Str("host", host).Msg("--all-ips: lookup failed, probing the name instead")
		return nil
	}
	addrs := usableAddrs(raw)
	if len(addrs) == 0 {
		a.log.Warn().Str("host", host).Msg("--all-ips: no usable address, probing the name instead")
		return nil
	}
	if len(addrs) > maxIPsPerHost {
		a.log.Warn().Str("host", host).Int("addresses", len(addrs)).Int("probed", maxIPsPerHost).Msg("--all-ips: more addresses than the limit, the rest are not probed")
		addrs = addrs[:maxIPsPerHost]
	}
	return addrs
}

// usableAddrs drops repeats and addresses that cannot name a server (0.0.0.0
// and :: reach this machine when dialled, which is what a sinkholed name
// resolves to, and multicast reaches nobody in particular), unmaps IPv4 in
// IPv6, and orders IPv4 before IPv6 and each family by address.
func usableAddrs(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, ad := range in {
		ad = ad.Unmap().WithZone("")
		if !ad.IsValid() || ad.IsUnspecified() || ad.IsMulticast() || seen[ad] {
			continue
		}
		seen[ad] = true
		out = append(out, ad)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Less(out[j])
	})
	return out
}

// tlsOptions maps the flags and one target to the options of a TLS probe.
func (a *app) tlsOptions(d dial.ContextDialer, t input.Target) tlsprobe.Options {
	sni := t.SNI
	if sni == "" {
		sni = a.o.sni
	}
	proto := t.StartTLS()
	return tlsprobe.Options{
		Host: t.Host, Port: t.Port, SNI: sni, IP: t.IP,
		Timeout: a.timeoutFor(proto != ""), Dialer: d,
		StartTLS: proto, Helo: a.o.helo,
		Profile: a.profile(), PerTarget: a.o.perTarget, Retries: a.o.retries,
		Score: a.o.score, Require: a.requirement(), Roots: a.roots,
	}
}

func (a *app) probeTLS(ctx context.Context, d dial.ContextDialer, t input.Target) *check.Report {
	o := a.tlsOptions(d, t)
	a.log.Debug().Str("host", t.Host).Int("port", t.Port).Str("ip", t.IP).Str("starttls", string(o.StartTLS)).Msg("tls probe")
	return tlsprobe.Probe(ctx, o)
}

// sshOptions maps the flags and one target to the options of an SSH probe. The
// SSH probe reads the KEX lists and, unless the profile is quick, confirms every
// ML-KEM hybrid the server advertises with a key exchange of its own.
func (a *app) sshOptions(d dial.ContextDialer, t input.Target) sshprobe.Options {
	return sshprobe.Options{
		Host: t.Host, Port: t.Port, IP: t.IP, Timeout: a.timeout(), Dialer: d,
		Confirm: a.profile() != tlsprobe.ProfileQuick, Retries: a.o.retries,
		KnownHosts: a.knownHosts,
		Require:    a.sshRequirement(),
	}
}

// sshRequirement is the --require gate that also applies to SSH targets:
// only cnsa2 has an SSH reading.
func (a *app) sshRequirement() string {
	if a.requirement() == tlsprobe.RequireCNSA2 {
		return sshprobe.RequireCNSA2
	}
	return ""
}

// loadKnownHosts reads --known-hosts once per run, and only when a target is
// SSH. A file named on the command line must load; otherwise ssh's default
// user and global files are read, each only when it exists and parses.
func (a *app) loadKnownHosts(ts []input.Target) error {
	a.knownHosts = nil
	need := false
	for _, t := range ts {
		if t.Service == input.ServiceSSH {
			need = true
			break
		}
	}
	if !need || strings.EqualFold(a.o.knownHosts, "none") {
		return nil
	}
	if a.o.knownHosts != "" {
		kh, err := sshprobe.LoadKnownHosts(expandTilde(a.o.knownHosts))
		if err != nil {
			return fmt.Errorf("--known-hosts: %w", err)
		}
		a.knownHosts = kh
		return nil
	}
	var ks []*sshprobe.KnownHosts
	for _, p := range a.defaultKnownHosts {
		if kh, err := sshprobe.LoadKnownHosts(expandTilde(p)); err == nil {
			ks = append(ks, kh)
		}
	}
	a.knownHosts = sshprobe.MergeKnownHosts(ks...)
	return nil
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + p[1:]
		}
	}
	return p
}

func (a *app) probeSSH(ctx context.Context, d dial.ContextDialer, t input.Target) *check.Report {
	a.log.Debug().Str("host", t.Host).Int("port", t.Port).Str("ip", t.IP).Msg("ssh probe")
	return sshprobe.Probe(ctx, a.sshOptions(d, t))
}

// probeTarget runs the probe that fits the service of the target.
func (a *app) probeTarget(ctx context.Context, d dial.ContextDialer, t input.Target) *check.Report {
	switch t.Service {
	case input.ServiceSSH:
		return a.probeSSH(ctx, d, t)
	case input.ServiceOpenVPN, input.ServiceOpenVPNTCP:
		return a.probeOpenVPN(ctx, d, t, openvpn.Wrap{}, nil)
	case input.ServiceIKE:
		return a.probeIKE(ctx, t)
	}
	return a.probeTLS(ctx, d, t)
}

// forEach calls fn(0) .. fn(n-1) on up to workers goroutines (at least one) and
// returns when every started call has returned. Once ctx is done no further
// index is handed out.
func forEach(ctx context.Context, n, workers int, fn func(i int)) {
	if workers < 1 {
		workers = 1
	}
	if workers > n {
		workers = n
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				fn(i)
			}
		}()
	}
feed:
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		select {
		case idx <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(idx)
	wg.Wait()
}

// run probes the targets and appends their reports to a.reports in the order of
// the targets, whatever order the probes finish in. A cancelled context ends the
// scan: targets that had not started get no report.
func (a *app) run(ctx context.Context, ts []input.Target) error {
	d, err := a.dialer()
	if err != nil {
		return err
	}
	if a.o.allIPs {
		ts = a.expand(ctx, ts)
	}
	if err := a.loadKnownHosts(ts); err != nil {
		return err
	}
	reps := make([]*check.Report, len(ts))
	forEach(ctx, len(ts), a.o.concurrency, func(i int) {
		reps[i] = a.probeTarget(ctx, d, ts[i])
		if reps[i] != nil && ts[i].Line > 0 && a.o.inputFile != "" && a.o.inputFile != "-" {
			reps[i].Origin = &check.Origin{File: a.o.inputFile, Line: ts[i].Line}
		}
	})
	var all, tlsReps []*check.Report
	for i, r := range reps {
		if r == nil {
			continue
		}
		addNISTNote(r)
		all = append(all, r)
		// The control endpoint checks the network path TLS takes; an
		// OpenVPN control channel or an IKE exchange does not take it.
		if s := ts[i].Service; s != input.ServiceSSH && s != input.ServiceIKE && s != input.ServiceOpenVPN && s != input.ServiceOpenVPNTCP {
			tlsReps = append(tlsReps, r)
		}
	}
	// A control probe cannot tell anything about the network once the scan was
	// interrupted: its failure would be the interruption.
	if ctx.Err() == nil {
		a.controlGate(ctx, d, tlsReps)
	} else {
		fmt.Fprintf(a.stderr(), "interrupted after probing %d of %d %s; the report is partial\n", len(all), len(ts), plural(len(ts), "target"))
	}
	a.reports = append(a.reports, all...)
	return a.emit()
}

// nistNote is added to a network report whose key exchange is classical.
const nistNote = "NIST IR 8547 (October 2026): classical key establishment is deprecated after 2030 and disallowed after 2035; " +
	"high-impact federal systems must move by 2030-12-31"

// addNISTNote dates a classical posture with NIST's transition timeline.
func addNISTNote(r *check.Report) {
	if r.Posture == check.PostureClassical && (r.Service == "tls" || r.Service == "ssh" || r.Service == "ike") {
		r.Note(nistNote)
	}
}
