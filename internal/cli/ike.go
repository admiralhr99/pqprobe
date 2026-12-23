package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/ikeprobe"
	"github.com/admiralhr99/pqprobe/internal/input"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

// probeIKE runs the IKE_SA_INIT probes. IKE is UDP, so a SOCKS5 proxy cannot
// carry it: with one configured the target is reported unknown rather than
// probed around the proxy.
func (a *app) probeIKE(ctx context.Context, t input.Target) *check.Report {
	if dial.Proxied(a.o.socks5) {
		rep := check.New("ike", t.String())
		rep.Add(check.Result{ID: "IKE-SA-INIT", Title: "IKEv2 responder", Status: check.Unknown,
			Detail: "not probed: IKE runs over UDP, which the configured SOCKS5 proxy (--socks5 or ALL_PROXY) cannot carry"})
		if req := a.requirement(); req != "" {
			rep.Add(check.Result{ID: "IKE-REQUIRE", Title: "Required: " + req, Status: check.Unknown,
				Detail: "--require cannot be confirmed: IKE over UDP cannot run through the configured SOCKS5 proxy"})
		}
		return rep
	}
	a.log.Debug().Str("host", t.Host).Int("port", t.Port).Str("ip", t.IP).Msg("ike probe")
	return ikeprobe.Probe(ctx, ikeprobe.Options{
		Host: t.Host, Port: t.Port, IP: t.IP, Timeout: a.timeout(), Retries: a.o.retries,
		Thorough: a.profile() == tlsprobe.ProfileThorough, Require: a.requirement(),
	})
}

func (a *app) ikeCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "ike <host[:port]>...",
		Short: "Read an IKEv2 responder's key-exchange choices from IKE_SA_INIT, no auth (default UDP port 500)",
		Long: `Probe an IKEv2 (IPsec VPN) responder with IKE_SA_INIT requests and read which
key exchange it selects: classical only, ML-KEM as an additional key exchange
(RFC 9370, as strongSwan's ke1_mlkem768), or, in the thorough profile, ML-KEM
on its own. Each probe is one request and its response; nothing goes past
IKE_SA_INIT, so no IKE SA is authenticated or installed. Port 4500 adds the
non-ESP marker of UDP encapsulation.`,
		Example: `  pqprobe ike vpn.example.com
  pqprobe ike --require cnsa2 vpn.example.com:4500
  pqprobe scan ike://vpn.example.com`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ts, err := splitTargets(args, 500, input.ServiceIKE)
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), ts)
		},
	}
	c.Flags().BoolVar(&a.o.allIPs, "all-ips", false, "probe every address the name resolves to, not the one the system picks")
	a.probeFlags(c, false)
	return c
}
