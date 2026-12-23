package cli

import (
	"context"
	"crypto/x509"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/input"
	"github.com/admiralhr99/pqprobe/internal/openvpn"
	"github.com/admiralhr99/pqprobe/internal/safetext"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

// openvpnNote explains how the TLS findings of an OpenVPN report apply.
const openvpnNote = "OpenVPN: these TLS results describe the control channel, which also keys the data channel. The group comes from the TLS library " +
	"(X25519MLKEM768 first with OpenSSL 3.5+) unless tls-groups overrides it. The certificates belong to the VPN's private PKI, so browser " +
	"root-program dates (TLS-CHAIN-P256-CA) do not bind them; NIST IR 8547's 2030 deprecation does."

// maxLiveRemotes caps how many remote entries of one profile --live probes.
const maxLiveRemotes = 4

// probeOpenVPN runs the TLS probes inside OpenVPN control channels. wrap and
// roots come from a client profile; for a bare openvpn:// target they are
// the zero Wrap (no tls-auth or tls-crypt) and the --ca-cert roots.
func (a *app) probeOpenVPN(ctx context.Context, d dial.ContextDialer, t input.Target, w openvpn.Wrap, roots *x509.CertPool) *check.Report {
	proto := "udp"
	if t.Service == input.ServiceOpenVPNTCP {
		proto = "tcp"
	}
	st := &openvpn.Stats{}
	o := a.tlsOptions(d, t)
	o.StartTLS, o.Tunnel = "", "openvpn"
	o.Dialer = &openvpn.Dialer{Base: d, Proto: proto, Wrap: w, Stats: st}
	o.Timeout = a.timeoutFor(true)
	if roots != nil {
		o.Roots = roots
	}
	a.log.Debug().Str("host", t.Host).Int("port", t.Port).Str("proto", proto).Str("wrap", w.Mode).Msg("openvpn probe")
	rep := tlsprobe.Probe(ctx, o)
	rep.Results = append([]check.Result{sessionResult(st, proto, w.Mode)}, rep.Results...)
	rep.Note(openvpnNote)
	for _, r := range rep.Results {
		if r.Status == check.Unknown && strings.Contains(r.Raw, openvpn.ErrSilent.Error()) {
			rep.Note("OpenVPN does not forward a refused handshake's TLS alert, so groups, versions and suites the server refuses are reported unknown (no TLS reply), not refused; what it accepted is certain.")
			break
		}
	}
	return rep
}

// sessionResult says whether the server answered OpenVPN's hard reset, which
// every TLS result of the report depends on.
func sessionResult(st *openvpn.Stats, proto, mode string) check.Result {
	how := proto
	if mode != "" {
		how += ", " + mode
	} else {
		how += ", no tls-auth or tls-crypt"
	}
	res := check.Result{ID: "OVPN-SESSION", Title: "OpenVPN control channel (" + how + ")"}
	opened, silent, failed := st.Opened.Load(), st.NoReset.Load(), st.Failed.Load()
	switch {
	case opened > 0:
		res.Status, res.Evidence = check.Pass, check.EvidenceReply
		res.Detail = fmt.Sprintf("the server answered %d of %d OpenVPN sessions; the TLS results come from inside its control channel", opened, opened+silent+failed)
	case silent > 0:
		res.Status = check.Unknown
		res.Detail = openvpn.ErrNoReset.Error()
		if mode != "" {
			res.Detail = "no answer to the OpenVPN hard reset with the profile's " + mode + " key: the key, the key direction, the port or the protocol may not match the server"
		}
	default:
		res.Status = check.Unknown
		res.Detail = "no OpenVPN session could be opened (the connection failed)"
	}
	return res
}

func (a *app) openvpnCmd() *cobra.Command {
	var live bool
	c := &cobra.Command{
		Use:     "openvpn <config>...",
		Aliases: []string{"ovpn"},
		Short:   "Audit OpenVPN configs; with --live, probe the profile's servers through their control channel",
		Long: `Audit OpenVPN 2.x configuration files (client .ovpn profiles or server configs)
for what decides post-quantum key exchange: tls-groups, the TLS versions, the
control-channel wrapping, the data-channel ciphers and the certificate keys.
Key material is never printed.

--live also probes every remote of a client profile (up to 4): the TLS probes
run inside OpenVPN control channels opened with the profile's tls-auth,
tls-crypt or tls-crypt-v2 key and verified against its CA, and stop at the
TLS handshake. No client certificate is presented and nothing authenticates.
A server without tls-auth or tls-crypt can also be probed directly:
pqprobe scan openvpn://vpn.example.com (UDP 1194) or openvpn+tcp://...`,
		Example: `  pqprobe openvpn client.ovpn
  pqprobe openvpn --live client.ovpn
  pqprobe openvpn /etc/openvpn/server/server.conf`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.o.require != "" && !live {
				return fmt.Errorf("--require gates what a server negotiates: use it with --live (a config audit alone cannot meet it)")
			}
			var d dial.ContextDialer
			if live {
				var err error
				if d, err = a.dialer(); err != nil {
					return err
				}
			}
			for _, path := range args {
				rep, prof, err := analyzeOpenVPNFile(path)
				if err != nil {
					return err
				}
				rep.Origin = &check.Origin{File: path}
				a.reports = append(a.reports, rep)
				if live {
					a.reports = append(a.reports, a.liveOpenVPN(cmd.Context(), d, path, prof)...)
				}
			}
			return a.emit()
		},
	}
	c.Flags().BoolVar(&live, "live", false, "also probe the profile's remote servers through the OpenVPN control channel, with its keys and CA")
	a.probeFlags(c, true)
	return c
}

func analyzeOpenVPNFile(path string) (*check.Report, *openvpn.Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var mode fs.FileMode
	haveMode := false
	if st, err := f.Stat(); err == nil {
		mode, haveMode = st.Mode(), true
	}
	p, err := openvpn.ParseProfile(f, path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return openvpn.AnalyzeConf(path, p, mode, haveMode), p, nil
}

// liveOpenVPN probes the remotes of a client profile.
func (a *app) liveOpenVPN(ctx context.Context, d dial.ContextDialer, path string, p *openvpn.Profile) []*check.Report {
	remotes := p.Remotes()
	if len(remotes) == 0 {
		rep := check.New("tls", path)
		rep.StartTLS = "openvpn"
		rep.Add(check.Result{ID: "OVPN-SESSION", Title: "OpenVPN control channel", Status: check.Unknown,
			Detail: "the file names no remote (a server configuration?): probe a server with pqprobe scan openvpn://host:port or openvpn+tcp://host:port"})
		a.unconfirmedRequire(rep, "the profile names no remote")
		return []*check.Report{rep}
	}
	w, err := p.ClientWrap()
	if err != nil {
		rep := check.New("tls", path)
		rep.StartTLS = "openvpn"
		rep.Add(check.Result{ID: "OVPN-SESSION", Title: "OpenVPN control channel", Status: check.Unknown,
			Detail: "the profile's control-channel key cannot be used: " + safetext.Clean(err.Error(), 160)})
		a.unconfirmedRequire(rep, "the profile's control-channel key cannot be used")
		return []*check.Report{rep}
	}
	roots := p.CAPool()
	if roots == nil {
		roots = a.roots
	}
	seen := map[string]bool{}
	var out []*check.Report
	for _, r := range remotes {
		key := net.JoinHostPort(r.Host, strconv.Itoa(r.Port)) + "/" + r.Proto
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(seen) > maxLiveRemotes {
			a.log.Warn().Str("profile", path).Int("probed", maxLiveRemotes).Msg("--live: more remotes than the limit, the rest are not probed")
			break
		}
		svc := input.ServiceOpenVPN
		if r.Proto == "tcp" {
			svc = input.ServiceOpenVPNTCP
		}
		rep := a.probeOpenVPN(ctx, d, input.Target{Host: r.Host, Port: r.Port, Service: svc}, w, roots)
		rep.Origin = &check.Origin{File: path, Line: r.Line}
		addNISTNote(rep)
		out = append(out, rep)
	}
	return out
}

// unconfirmedRequire adds an unknown TLS-REQUIRE to a report that could not
// be probed, so --require exits 3 instead of passing silently. The titles are
// the ones tlsprobe uses.
func (a *app) unconfirmedRequire(rep *check.Report, why string) {
	req := a.requirement()
	if req == "" {
		return
	}
	title := "Required mode: " + req
	if req == tlsprobe.RequireCNSA2 {
		title = "Required: CNSA 2.0 (transitional)"
	}
	rep.Add(check.Result{ID: "TLS-REQUIRE", Title: title, Status: check.Unknown, Detail: "--require cannot be confirmed: " + why})
}
