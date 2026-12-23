// Package cli wires the pqprobe commands.
package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/explain"
	"github.com/admiralhr99/pqprobe/internal/input"
	"github.com/admiralhr99/pqprobe/internal/localcheck"
	"github.com/admiralhr99/pqprobe/internal/policy"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/starttls"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
	"github.com/admiralhr99/pqprobe/internal/update"
	"github.com/admiralhr99/pqprobe/internal/wgcheck"
)

// Exit codes.
const (
	ExitOK        = 0
	ExitError     = 1 // usage or runtime error
	ExitThreshold = 2 // --fail-on threshold violated by a demonstrated posture
	ExitUnknown   = 3 // nothing violated, but a target could not be confirmed
)

// exitFor decides the exit code from the reports. A violated threshold wins,
// and so does a TLS-REQUIRE that failed. Otherwise, when a gate is active
// (--fail-on != none), an unknown posture is reported as 3 so an unreachable
// target can never pass a CI gate silently; a --require that could not be
// decided is 3 on its own, because giving --require is the gate.
func exitFor(reports []*check.Report, failOn string) int {
	threshold := strings.ToLower(strings.TrimSpace(failOn))
	unknown, requireUnknown := false, false
	for _, r := range reports {
		if check.FailsOn(r.Posture, threshold) {
			return ExitThreshold
		}
		if r.Posture == check.PostureUnknown {
			unknown = true
		}
		for _, id := range requireIDs {
			if req := r.Find(id); req != nil {
				switch req.Status {
				case check.Fail:
					return ExitThreshold
				case check.Pass:
				default:
					requireUnknown = true
				}
			}
		}
	}
	if requireUnknown || (unknown && threshold != "" && threshold != "none") {
		return ExitUnknown
	}
	return ExitOK
}

type opts struct {
	json        bool   // --json, the alias of --format json
	formatFlag  string // --format as given
	cbomVersion string // --cbom-version: the CycloneDX spec of --format cbom
	output      string // --output: write the report here instead of stdout
	color       string // --color: auto, always or never
	socks5      string
	timeout     time.Duration
	timeoutSet  bool // --timeout was given: it also covers STARTTLS targets
	failOn      string
	policy      string
	noControl   bool
	verbose     bool
	sni         string
	controlH    []string // --control-host: hybrid-capable endpoints, tried in order
	starttls    string   // tls command: upgrade in-band with this protocol
	helo        string   // EHLO name for STARTTLS smtp
	allIPs      bool     // probe every address a name resolves to
	inputFile   string   // scan: target list ("-" is stdin)
	nmapFile    string   // scan: Nmap XML ("-" is stdin)
	concurrency int      // targets probed at the same time (below 1 means 1)
	profile     string   // quick, standard or thorough
	perTarget   int      // handshakes open at once against one target; 0 is the engine's default
	retries     int      // extra attempts after a timeout, reset or early close
	require     string   // hybrid or pq-only: the TLS-REQUIRE gate
	score       bool     // add the 100-point score to TLS reports
	caCert      string   // PEM file of extra root CAs, added to the system roots
	knownHosts  string   // ssh: known_hosts file to compare host keys with; "none" disables
	sarifFile   string   // --format sarif: file for findings that came from no file
}

// Defaults of the probe flags.
const (
	defaultConcurrency = 4
	defaultRetries     = 1
)

type app struct {
	o       opts
	version string
	out     io.Writer
	log     zerolog.Logger
	reports []*check.Report

	// knownHosts is the parsed known_hosts of the current run, nil when there
	// is none; defaultKnownHosts are the files read when --known-hosts is not
	// given, ssh's default user and global files (set by Execute, empty in
	// tests).
	knownHosts        *sshprobe.KnownHosts
	defaultKnownHosts []string
	roots             *x509.CertPool

	// Seams for tests; the zero values are the process's own.
	resolver resolver  // --all-ips lookups: net.DefaultResolver
	stdin    io.Reader // -i - and --nmap -: os.Stdin
	errw     io.Writer // notices that are not log lines: os.Stderr
	logOut   io.Writer // log lines: os.Stderr; nil in tests, which keep a.log as it is
	// updateHook adjusts the update's options (tests point it at a fake server).
	updateHook func(*update.Options)
}

// Execute runs the CLI and returns the process exit code.
func Execute(version string) int {
	a := &app{version: version, out: os.Stdout, logOut: os.Stderr}
	if home, err := os.UserHomeDir(); err == nil {
		a.defaultKnownHosts = []string{filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "known_hosts2")}
	}
	if runtime.GOOS != "windows" {
		a.defaultKnownHosts = append(a.defaultKnownHosts, "/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2")
	}
	a.log = zerolog.New(a.logWriter()).With().Timestamp().Logger().Level(zerolog.WarnLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	root := a.rootCmd()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs(normalizeArgs(os.Args[1:]))
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return ExitError
	}
	if ctx.Err() != nil {
		return ExitError
	}
	return exitFor(a.reports, a.o.failOn)
}

func (a *app) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:     "pqprobe",
		Short:   "Check post-quantum status of TLS, SSH, WireGuard, OpenVPN and IKEv2 (read-only)",
		Version: a.version,
		Long: `pqprobe reports whether connections and local configuration use post-quantum
cryptography. It is read-only: no probe authenticates or sends application data.
TLS probes end at the handshake, STARTTLS stops at the upgrade, the SSH
confirming exchange is dropped before NEWKEYS, OpenVPN probes stop at the TLS
handshake inside the control channel, and IKE probes at IKE_SA_INIT. WireGuard
and OpenVPN configuration checks only read files and interface state.

Exit codes: 0 ok, 1 error, 2 a --fail-on threshold was violated or a --require
was not met, 3 could not confirm (a target was unknown while a --fail-on gate is
active, or a --require could not be decided).`,
	}
	f := root.PersistentFlags()
	f.StringVar(&a.o.formatFlag, "format", "", "output format: "+formatList+" (default text)")
	f.BoolVar(&a.o.json, "json", false, "alias for --format json")
	f.StringVar(&a.o.cbomVersion, "cbom-version", cbomSpec17, "CycloneDX version of --format cbom: "+cbomSpec17+"|"+cbomSpec16)
	f.StringVarP(&a.o.output, "output", "o", "", "write the report to FILE (mode 0600) instead of stdout")
	f.StringVar(&a.o.sarifFile, "sarif-file", "", "with --format sarif: repository file to point findings at when they came from no -i target file or config "+
		"(GitHub code scanning shows only findings that point at a file)")
	f.StringVar(&a.o.socks5, "socks5", "", "dial through a SOCKS5 proxy (host:port); default honours ALL_PROXY")
	f.DurationVar(&a.o.timeout, "timeout", defaultTimeout, "timeout for each connection, including its handshake (STARTTLS targets: 15s unless set)")
	f.StringVar(&a.o.failOn, "fail-on", "none", "exit 2 when a posture is at or below: classical|partial|unknown|none")
	f.StringVar(&a.o.policy, "policy", "default", "default|cnsa: cnsa turns the NSA-advisory results into warnings and caps a pq posture at partial")
	f.BoolVarP(&a.o.verbose, "verbose", "v", false, "show raw errors and debug logs")
	f.StringVar(&a.o.color, "color", colorAuto, "colour the text report: auto (terminal only, off with NO_COLOR)|always|never")
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		a.o.timeoutSet = cmd.Flags().Changed("timeout")
		if a.logOut != nil {
			a.log = a.log.Output(a.logWriter())
		}
		if a.o.verbose {
			a.log = a.log.Level(zerolog.DebugLevel)
		}
		if !policy.Valid(a.o.policy) {
			return fmt.Errorf("unknown --policy %q (use default or cnsa)", a.o.policy)
		}
		if err := a.validate(cmd); err != nil {
			return err
		}
		return nil
	}
	root.AddCommand(a.tlsCmd(), a.sshCmd(), a.scanCmd(), a.wgCmd(), a.openvpnCmd(), a.ikeCmd(), a.localCmd(), a.explainCmd(), a.updateCmd())
	return root
}

// validate checks the flags that a long scan would otherwise trip over at its
// end, or never notice: it runs before anything is probed.
func (a *app) validate(cmd *cobra.Command) error {
	format, err := a.o.format()
	if err != nil {
		return err
	}
	if a.o.sarifFile != "" && format != formatSARIF {
		return fmt.Errorf("--sarif-file needs --format sarif")
	}
	if _, err := parseColor(a.o.color); err != nil {
		return err
	}
	if !check.ValidFailOn(a.o.failOn) {
		return fmt.Errorf("unknown --fail-on %q (use classical, partial, unknown or none)", a.o.failOn)
	}
	if cmd.Name() == "explain" {
		return nil
	}
	if err := checkOutputPath(a.o.output); err != nil {
		return err
	}
	if err := a.loadCACert(); err != nil {
		return err
	}
	if _, err := tlsprobe.ParseProfile(a.o.profile); err != nil {
		return fmt.Errorf("--profile: %w", err)
	}
	if _, err := tlsprobe.ParseRequire(a.o.require); err != nil {
		return err
	}
	switch {
	case cmd.Flags().Changed("concurrency") && a.o.concurrency < 1:
		return fmt.Errorf("--concurrency %d: want at least 1", a.o.concurrency)
	case a.o.perTarget < 0:
		return fmt.Errorf("--per-target %d: want 0 (the default) or more", a.o.perTarget)
	case a.o.retries < 0:
		return fmt.Errorf("--retries %d: want 0 or more", a.o.retries)
	}
	return nil
}

func (a *app) profile() tlsprobe.Profile {
	p, _ := tlsprobe.ParseProfile(a.o.profile)
	return p
}

func (a *app) requirement() string {
	r, _ := tlsprobe.ParseRequire(a.o.require)
	return r
}

// emit applies the policy and writes the reports in the chosen format, to
// stdout or to --output.
func (a *app) emit() error {
	if err := policy.Apply(a.o.policy, a.reports); err != nil {
		return err
	}
	format, err := a.o.format()
	if err != nil {
		return err
	}
	if format == formatSARIF {
		a.anchorSARIF()
	}
	p := palette{on: format == formatText && a.colorOn()}
	err = writeOutput(a.o.output, a.out, func(w io.Writer) error {
		return renderColor(w, format, a.version, a.reports, a.o.verbose, p)
	})
	if err != nil {
		return err
	}
	if a.o.output != "" {
		fmt.Fprintf(a.stderr(), "wrote %d %s to %s\n", len(a.reports), plural(len(a.reports), "report"), a.o.output)
	}
	return nil
}

// anchorSARIF points reports that came from no file at --sarif-file, and says
// on stderr how many findings GitHub code scanning will not be able to show.
func (a *app) anchorSARIF() {
	if a.o.sarifFile != "" {
		for _, r := range a.reports {
			if r != nil && (r.Origin == nil || r.Origin.File == "") {
				r.Origin = &check.Origin{File: a.o.sarifFile}
			}
		}
	}
	if n := sarifUnanchored(a.reports); n > 0 {
		fmt.Fprintf(a.stderr(), "sarif: %d %s point at no file, and GitHub code scanning does not show those: "+
			"list the targets in a file in the repository and pass it with -i, or name a file with --sarif-file\n", n, plural(n, "finding"))
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// probeFlags adds the flags that shape how targets are probed. The TLS-only
// ones are left off the ssh command.
func (a *app) probeFlags(c *cobra.Command, tls bool) {
	f := c.Flags()
	f.StringVar(&a.o.profile, "profile", "standard", "how much to probe: quick|standard|thorough")
	f.IntVar(&a.o.concurrency, "concurrency", defaultConcurrency, "targets probed at the same time")
	f.IntVar(&a.o.retries, "retries", defaultRetries, "extra attempts after a timeout, reset or early close: 1 means up to 2 connections per probe (an alert or a refusal is never retried)")
	f.StringVar(&a.o.require, "require", "", "gate: hybrid|pq-only (TLS and IKE) or cnsa2 (TLS, SSH and IKE); exit 2 when a target does not meet it, 3 when that cannot be decided")
	if tls {
		f.IntVar(&a.o.perTarget, "per-target", 0, "handshakes open at once against one target (default 8; 2 for STARTTLS)")
		f.BoolVar(&a.o.score, "score", false, "add the 100-point score to TLS reports")
		f.StringVar(&a.o.caCert, "ca-cert", "", "PEM file of extra root CA certificates, added to the system roots for TLS chain verification")
	}
}

func (a *app) loadCACert() error {
	a.roots = nil
	if a.o.caCert == "" {
		return nil
	}
	p := a.o.caCert
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = home + p[1:]
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("--ca-cert: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(b) {
		return fmt.Errorf("--ca-cert %q: no PEM certificates found", a.o.caCert)
	}
	// The bundle is added to the system roots, not substituted for them, so a
	// scan that mixes internal and public targets verifies both.
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(b)
	a.roots = pool
	return nil
}

func (a *app) dialer() (dial.ContextDialer, error) { return dial.New(a.o.socks5, a.timeout()) }

// defaultControlHosts are hybrid-capable endpoints run by different operators,
// so one operator being blocked or down does not void the control.
var defaultControlHosts = []string{"cloudflare.com", "www.google.com"}

// controlGate runs the control probe once per scan and downgrades negative
// TLS findings when the local network breaks hybrid TLS.
func (a *app) controlGate(ctx context.Context, d dial.ContextDialer, tlsReports []*check.Report) {
	if a.o.noControl || len(tlsReports) == 0 {
		return
	}
	probe := func(host string) error { return tlsprobe.Control(ctx, d, host, a.timeout()) }
	if failures, ok := runControl(ctx, probe, a.controlHosts(), tlsReports); !ok {
		a.log.Warn().Strs("control", failures).Msg("every control endpoint failed")
	}
}

// controlHosts is the --control-host list, comma-separated values split.
func (a *app) controlHosts() []string {
	var out []string
	for _, v := range a.o.controlH {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				out = append(out, h)
			}
		}
	}
	if len(out) == 0 {
		return defaultControlHosts
	}
	return out
}

// runControl tries the control endpoints in order until one completes an
// X25519MLKEM768 handshake. Every TLS report gets a note naming the endpoint
// that passed and any that failed before it, so the report shows what its
// negative results rest on. When all fail, the negative findings are
// demoted to unknown. It returns the failures and whether one passed.
func runControl(ctx context.Context, probe func(string) error, hosts []string, reps []*check.Report) ([]string, bool) {
	var failed []string
	for _, h := range hosts {
		err := probe(h)
		if err == nil {
			note := "control: " + h + " completed an X25519MLKEM768 handshake from this network, so negative results are attributed to the targets"
			if len(failed) > 0 {
				note += " (" + strings.Join(failed, "; ") + ")"
			}
			for _, r := range reps {
				r.Note(note)
			}
			return failed, true
		}
		failed = append(failed, h+" failed: "+err.Error())
		if ctx.Err() != nil {
			break
		}
	}
	cause := errors.New(strings.Join(failed, "; "))
	for _, r := range reps {
		tlsprobe.ApplyControlFailure(r, cause)
	}
	return failed, false
}

func (a *app) tlsCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "tls <host[:port]>...",
		Short: "Probe TLS 1.3 hybrid key-exchange groups (default port 443)",
		Example: `  pqprobe tls example.com
  pqprobe tls --starttls smtp mail.example.com        # port 25
  pqprobe tls --starttls imap mail.example.com:143
  pqprobe tls --all-ips example.com`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ts, err := a.tlsTargets(args)
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), ts)
		},
	}
	c.Flags().StringVar(&a.o.sni, "sni", "", "SNI to send (default: the host; useful for IPs and fronted/REALITY-style setups)")
	c.Flags().StringVar(&a.o.starttls, "starttls", "", "upgrade in-band first: "+protocolList()+" (the default port follows the protocol)")
	c.Flags().StringVar(&a.o.helo, "helo", "", "EHLO name for --starttls smtp (default "+starttls.DefaultHelo+")")
	c.Flags().BoolVar(&a.o.allIPs, "all-ips", false, "probe every address the name resolves to, not the one the system picks")
	c.Flags().BoolVar(&a.o.noControl, "no-control", false, "skip the control endpoint probe")
	a.controlFlag(c)
	a.probeFlags(c, true)
	return c
}

func (a *app) sshCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "ssh <host[:port]>...",
		Short: "Read an SSH server's advertised KEX/host-key lists, no auth (default port 22)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if a.o.require != "" && a.sshRequirement() == "" {
				return fmt.Errorf("--require %s applies to TLS targets; for ssh use --require cnsa2", a.o.require)
			}
			ts, err := splitTargets(args, 22, input.ServiceSSH)
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), ts)
		},
	}
	c.Flags().BoolVar(&a.o.allIPs, "all-ips", false, "probe every address the name resolves to, not the one the system picks")
	a.knownHostsFlag(c)
	a.probeFlags(c, false)
	return c
}

// controlFlag adds --control-host to the commands that probe TLS.
func (a *app) controlFlag(c *cobra.Command) {
	c.Flags().StringSliceVar(&a.o.controlH, "control-host", defaultControlHosts,
		"hybrid-capable control endpoints, tried in order until one completes a hybrid handshake (repeat or comma-separate)")
}

// knownHostsFlag adds --known-hosts to the commands that probe SSH.
func (a *app) knownHostsFlag(c *cobra.Command) {
	c.Flags().StringVar(&a.o.knownHosts, "known-hosts", "",
		`compare SSH host keys with this known_hosts file (default: those of ssh's default files that exist, ~/.ssh/known_hosts[2] and /etc/ssh/ssh_known_hosts[2]; "none" turns it off)`)
}

func (a *app) scanCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "scan [target]...",
		Short: "Scan TLS, STARTTLS, SSH, OpenVPN and IKE targets from arguments, a file or an Nmap XML",
		Long: `Scan a mix of targets. A target is host[:port[:service]], [v6]:port[:service] or
a URL (https://, ssh://, smtp://, imap://, pop3://, ftp://, postgres://, rdp://,
openvpn:// (UDP), openvpn+tcp://, ike://).

service is tls, ssh, openvpn, openvpn-tcp, ike, or a STARTTLS protocol
(` + protocolList() + `); the names imaps, pop3s, smtps, ftps and ldaps mean
TLS from the first byte on their usual ports. Without a service the port
decides: 22 is ssh; 25, 587, 143, 110, 21, 5432 and 3389 are their STARTTLS
protocol; 1194 is openvpn (UDP); 500 and 4500 are ike; anything else is TLS.

-i reads one target per line, optionally followed by the server name to send as
SNI (space, tab or comma separated; "#" starts a comment). --nmap reads the XML
of nmap -oX: every open TCP port whose service pqprobe can probe becomes a
target, and the ports it cannot are listed on stderr. "-" reads stdin.`,
		Example: `  pqprobe scan example.com host.example.net:3039:ssh 203.0.113.9:8443:tls
  pqprobe scan mail.example.com:25:smtp mail.example.com:143:imap db.example.com:5432
  pqprobe scan -i targets.txt --all-ips
  nmap -sV -p- -oX scan.xml 192.0.2.0/24 && pqprobe scan --nmap scan.xml
  pqprobe scan --json --fail-on classical example.com:443 example.com:22`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ts, err := a.collectTargets(args)
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), ts)
		},
	}
	c.Flags().StringVarP(&a.o.inputFile, "input", "i", "", `read targets from FILE, one per line with an optional SNI column ("-" is stdin)`)
	c.Flags().StringVar(&a.o.nmapFile, "nmap", "", `read targets from an Nmap XML file ("-" is stdin)`)
	c.Flags().BoolVar(&a.o.allIPs, "all-ips", false, "probe every address a name resolves to, not the one the system picks")
	c.Flags().StringVar(&a.o.sni, "sni", "", "SNI to send for TLS targets without their own")
	c.Flags().StringVar(&a.o.helo, "helo", "", "EHLO name for smtp targets (default "+starttls.DefaultHelo+")")
	c.Flags().BoolVar(&a.o.noControl, "no-control", false, "skip the control endpoint probe")
	a.controlFlag(c)
	a.knownHostsFlag(c)
	a.probeFlags(c, true)
	return c
}

func (a *app) wgCmd() *cobra.Command {
	wg := &cobra.Command{Use: "wireguard", Aliases: []string{"wg"}, Short: "WireGuard post-quantum posture (PSK / Rosenpass)"}

	wg.AddCommand(&cobra.Command{
		Use:   "conf <file>...",
		Short: "Analyse wg-quick config files (never prints key material)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, p := range args {
				rep, err := analyzeConfFile(p)
				if err != nil {
					return err
				}
				rep.Origin = &check.Origin{File: p}
				a.reports = append(a.reports, rep)
			}
			return a.emit()
		},
	})

	var watch, interval time.Duration
	live := &cobra.Command{
		Use:   "live [interface|all]",
		Short: "Inspect running WireGuard interfaces via `wg show dump` (needs root)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			iface := "all"
			if len(args) == 1 {
				iface = args[0]
			}
			rep := wgcheck.Live(cmd.Context(), sysrun.Exec{}, wgcheck.LiveOptions{Iface: iface, Watch: watch, Interval: interval})
			a.reports = append(a.reports, rep)
			return a.emit()
		},
	}
	live.Flags().DurationVar(&watch, "watch", 0, "sample the PSK for this long to observe Rosenpass rotation (e.g. 150s)")
	live.Flags().DurationVar(&interval, "interval", 10*time.Second, "sampling interval for --watch")
	wg.AddCommand(live)
	return wg
}

func analyzeConfFile(path string) (*check.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var mode fs.FileMode
	haveMode := false
	if st, err := f.Stat(); err == nil {
		mode, haveMode = st.Mode(), true
	}
	c, err := wgcheck.ParseConf(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return wgcheck.AnalyzeConf(path, c, mode, haveMode), nil
}

func (a *app) localCmd() *cobra.Command {
	var sshHost string
	var sshd bool
	var so localcheck.SSHDOptions
	c := &cobra.Command{
		Use:   "local",
		Short: "Check this machine: ssh client KEX, tool versions, Tailscale hybrid label, and with --sshd the SSH server's configuration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a.reports = append(a.reports, localcheck.Run(cmd.Context(), sysrun.Exec{}, sshHost)...)
			if sshd || so.Config != "" || so.Match != "" {
				so.ReadFile = os.ReadFile
				a.reports = append(a.reports, localcheck.SSHD(cmd.Context(), sysrun.Exec{}, so))
			}
			return a.emit()
		},
	}
	c.Flags().StringVar(&sshHost, "ssh-host", "", "evaluate `ssh -G <host>` so ~/.ssh/config overrides are included")
	c.Flags().BoolVar(&sshd, "sshd", false, "also audit the SSH server's effective configuration with sshd -T (usually needs root)")
	c.Flags().StringVar(&so.Config, "sshd-config", "", "sshd configuration file to evaluate (implies --sshd)")
	c.Flags().StringVar(&so.Match, "sshd-match", "", "connection spec for sshd Match blocks, e.g. user=root,host=h,addr=192.0.2.1 (implies --sshd)")
	return c
}

func (a *app) explainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "explain [ID]",
		Short: "Explain a result ID and how to fix it (no ID: list all IDs)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				for _, id := range explain.IDs() {
					fmt.Fprintln(a.out, id)
				}
				return nil
			}
			e, ok := explain.Lookup(args[0])
			if !ok {
				return fmt.Errorf("unknown ID %q; run `pqprobe explain` to list them", args[0])
			}
			fmt.Fprint(a.out, explain.Render(e))
			return nil
		},
	}
}
