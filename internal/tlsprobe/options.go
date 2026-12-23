package tlsprobe

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/dial"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// Profile selects how many probes run against a target.
type Profile string

// Profiles.
const (
	// ProfileQuick runs the three phase-1 handshakes and, only when the default
	// client did not already get X25519MLKEM768, a dedicated X25519MLKEM768 probe.
	ProfileQuick Profile = "quick"
	// ProfileStandard (the default) adds the secondary hybrid groups, static RSA
	// key exchange, pure ML-KEM-768, TLS 1.0/1.1, group preference and HelloRetryRequest.
	ProfileStandard Profile = "standard"
	// ProfileThorough adds pure ML-KEM-1024, ML-DSA authentication, forced
	// HelloRetryRequest, the large-ClientHello comparison and SSL 3.0.
	ProfileThorough Profile = "thorough"
)

// ParseProfile validates a --profile value; "" means standard.
func ParseProfile(s string) (Profile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard":
		return ProfileStandard, nil
	case "quick":
		return ProfileQuick, nil
	case "thorough":
		return ProfileThorough, nil
	}
	return "", fmt.Errorf("unknown profile %q (use quick, standard or thorough)", s)
}

// Values of Options.Require.
const (
	RequireHybrid = "hybrid"  // a hybrid group must be accepted and used by a default client
	RequirePQOnly = "pq-only" // as hybrid, and clients without a PQ group must be refused
	// RequireCNSA2 is CNSA 2.0, transitional: TLS 1.3, an ML-KEM-1024 group,
	// and a chain on ML-DSA-87 or on the CNSA 1.0 keys (P-384, P-521,
	// RSA-3072+) while public CAs cannot issue ML-DSA-87.
	RequireCNSA2 = "cnsa2"
)

// ParseRequire validates a --require value; "" means no requirement.
func ParseRequire(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case RequireHybrid:
		return RequireHybrid, nil
	case RequirePQOnly:
		return RequirePQOnly, nil
	case RequireCNSA2:
		return RequireCNSA2, nil
	}
	return "", fmt.Errorf("unknown --require %q (use hybrid, pq-only or cnsa2)", s)
}

const defaultPerTarget = 8

// defaultPerTargetStartTLS keeps a scan gentle on mail, FTP and database
// servers: every probe opens its own connection, and such a server counts each
// one as a session.
const defaultPerTargetStartTLS = 2

// Options configures a probe.
type Options struct {
	Host    string
	Port    int
	SNI     string // overrides the SNI; defaults to Host when Host is not an IP
	IP      string // dial this address instead of Host (--all-ips); Host stays the SNI
	Timeout time.Duration
	Dialer  dial.ContextDialer

	// StartTLS upgrades every connection in-band (smtp, imap, pop3, ftp or
	// postgres) before the TLS handshake; Probe wraps Dialer to do so.
	StartTLS starttls.Protocol
	Helo     string // EHLO name for StartTLS smtp; starttls.DefaultHelo when empty
	// Tunnel names the protocol whose channel Dialer carries the TLS records
	// in ("openvpn"); the caller supplies that Dialer. The report shows it in
	// its starttls field, the server name is not checked against the
	// certificate, and no UDP probe runs.
	Tunnel string

	Profile   Profile        // quick, standard (default) or thorough
	PerTarget int            // concurrent handshakes against this target (default 8)
	Retries   int            // extra attempts after a timeout, reset or EOF; alerts are never retried
	Score     bool           // compute the 100-point score
	Require   string         // "", RequireHybrid, RequirePQOnly or RequireCNSA2: adds TLS-REQUIRE
	Roots     *x509.CertPool // optional custom CA roots for certificate verification

	sem chan struct{} // set by Probe: bounds concurrent handshakes
}

// normalized fills defaults and creates the per-target semaphore.
func (o Options) normalized() Options {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	if o.Profile == "" {
		o.Profile = ProfileStandard
	}
	if o.PerTarget <= 0 {
		o.PerTarget = defaultPerTarget
		if o.StartTLS != "" || o.Tunnel != "" {
			o.PerTarget = defaultPerTargetStartTLS
		}
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.StartTLS != "" && o.Dialer != nil {
		if _, wrapped := o.Dialer.(*starttls.Dialer); !wrapped {
			o.Dialer = &starttls.Dialer{Base: o.Dialer, Proto: o.StartTLS, Helo: o.Helo}
		}
	}
	o.sem = make(chan struct{}, o.PerTarget)
	return o
}

// addr is the address that is dialed.
func (o Options) addr() string {
	host := o.Host
	if o.IP != "" {
		host = o.IP
	}
	return net.JoinHostPort(host, strconv.Itoa(o.Port))
}

// sni is the server name to send: the override, else Host unless that is an IP.
func (o Options) sni() string {
	name := o.SNI
	if name == "" && net.ParseIP(o.Host) == nil {
		name = o.Host
	}
	if net.ParseIP(name) != nil {
		return ""
	}
	return strings.TrimSuffix(name, ".")
}

// directUDP reports whether Dialer is a direct *net.Dialer (not a SOCKS5 proxy
// or STARTTLS wrapper), so UDP/QUIC probes will not bypass a configured proxy.
func (o Options) directUDP() bool {
	if o.StartTLS != "" || o.Tunnel != "" {
		return false
	}
	_, ok := o.Dialer.(*net.Dialer)
	return ok
}

// acquire takes a slot of the per-target semaphore; the returned func gives it
// back. Without a semaphore (Control, tests) it never blocks.
func (o Options) acquire(ctx context.Context) (func(), error) {
	if o.sem == nil {
		return func() {}, nil
	}
	select {
	case o.sem <- struct{}{}:
		return func() { <-o.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
