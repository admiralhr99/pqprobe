// Package sshprobe reads an SSH server's advertised algorithm lists (KEXINIT)
// without authenticating and reports post-quantum support. With
// Options.Confirm it also runs one key exchange per advertised ML-KEM hybrid
// and verifies the server's host-key signature over the exchange hash, which
// proves the server derived the same shared secret. It never authenticates,
// never sends credentials and drops the connection before NEWKEYS.
package sshprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/dial"
)

// Options configures a probe.
type Options struct {
	Host    string
	Port    int
	Timeout time.Duration
	Dialer  dial.ContextDialer
	// IP, when set, is the address dialed instead of resolving Host (--all-ips).
	IP string
	// Confirm runs one confirming key exchange per advertised ML-KEM hybrid
	// (see confirm.go). Off, only the advertised lists are read.
	Confirm bool
	// Retries is the number of extra attempts after a transient fault (timeout,
	// reset, early close). Refusals and non-SSH replies are never retried.
	Retries int
	// KnownHosts, when set, is compared with the host key of the first
	// confirming exchange whose signature verified (SSH-HOSTKEY-KNOWN), and
	// the host-key types it holds for the target are offered first.
	KnownHosts *KnownHosts
	// Require is "" or RequireCNSA2, which adds SSH-REQUIRE.
	Require string
}

// addr is the host:port to dial.
func (o Options) addr() string {
	h := o.Host
	if o.IP != "" {
		h = o.IP
	}
	return net.JoinHostPort(h, strconv.Itoa(o.Port))
}

const clientBanner = "SSH-2.0-pqprobe_0.1"

// maxPacket is the RFC 4253 minimum every implementation must accept.
const maxPacket = 35000

// Fetch connects, exchanges banners and returns the server banner and KEXINIT.
func Fetch(ctx context.Context, o Options) (string, *KexInit, error) {
	s, err := openSession(ctx, o)
	if err != nil {
		return "", nil, err
	}
	defer s.close()
	if err := s.sendBanner(); err != nil {
		return s.banner, nil, err
	}
	_, ki, err := s.readKexInit()
	if err != nil {
		return s.banner, nil, err
	}
	return s.banner, ki, nil
}

// fetchRetry is Fetch with the Options.Retries policy.
func fetchRetry(ctx context.Context, o Options) (string, *KexInit, error) {
	for attempt := 0; ; attempt++ {
		banner, ki, err := Fetch(ctx, o)
		if err == nil || attempt >= o.Retries || !transient(err) || ctx.Err() != nil || !pause(ctx, backoff(attempt)) {
			return banner, ki, err
		}
	}
}

func readPacket(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading packet: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 2 || n > maxPacket {
		return nil, fmt.Errorf("implausible packet length %d (not a plain SSH packet)", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("reading packet body: %w", err)
	}
	pad := int(buf[0])
	if pad < 4 || 1+pad > len(buf) {
		return nil, fmt.Errorf("bad padding length %d (RFC 4253 asks for 4 to 255 bytes within the packet)", pad)
	}
	return buf[1 : len(buf)-pad], nil
}

var openSSHVer = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

// Probe runs the SSH check set against one target.
func Probe(ctx context.Context, o Options) *check.Report {
	rep := check.New("ssh", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	rep.IP = o.IP
	rep.Auth = check.AuthUnknown
	banner, ki, err := fetchRetry(ctx, o)
	if err != nil {
		rep.Add(check.Result{ID: "SSH-KEX-PQ", Title: "Post-quantum hybrid KEX offered", Status: check.Unknown,
			Detail: "could not read the server's algorithm list", Raw: cleanText(err.Error())})
		if o.Require == RequireCNSA2 {
			rep.Add(check.Result{ID: "SSH-REQUIRE", Title: "Required: CNSA 2.0 (transitional)", Status: check.Unknown,
				Detail: "--require cnsa2 cannot be confirmed: the server's algorithm list could not be read"})
		}
		return rep
	}
	Analyze(rep, banner, ki)
	if o.Confirm {
		confirm(ctx, o, rep, ki)
	}
	if o.Require == RequireCNSA2 {
		rep.Add(cnsa2Result(ctx, o, ki))
	}
	return rep
}

// openSSHDefaultHostKeyAlgs is the client's default HostKeyAlgorithms from
// OpenSSH 10.6 on (myproposal.h, KEX_DEFAULT_PK_ALG). The post-quantum
// ssh-mldsa44-ed25519 comes last, after every classical type. In 10.4 and 10.5
// the client's effective default has no ML-DSA name at all.
var openSSHDefaultHostKeyAlgs = []string{
	"ssh-ed25519-cert-v01@openssh.com",
	"ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521-cert-v01@openssh.com",
	"sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
	"rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
	"ssh-mldsa44-ed25519-cert",
	"ssh-ed25519",
	"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
	"rsa-sha2-512", "rsa-sha2-256",
	"ssh-mldsa44-ed25519",
}

// stockHostKey is the host-key algorithm a stock OpenSSH 10.6+ client picks
// from the server's list: the first of its defaults the server offers. It
// leaves out ssh's own reordering toward key types known_hosts already holds
// for the host, which keeps an existing classical key in use for longer.
func stockHostKey(server []string) string {
	offered := make(map[string]bool, len(server))
	for _, s := range server {
		offered[s] = true
	}
	for _, a := range openSSHDefaultHostKeyAlgs {
		if offered[a] {
			return a
		}
	}
	return ""
}

// stockHostKeyNote says what a stock client does with a server that offers
// a post-quantum host key (derived from OpenSSH's defaults, not observed).
func stockHostKeyNote(server []string) string {
	switch pick := stockHostKey(server); {
	case pick == "":
		return "no host-key type that a stock OpenSSH client offers by default (derived)"
	case IsPQHostKey(pick):
		return "a stock OpenSSH 10.6+ client authenticates the server with it, since no other type is offered; clients older than 10.6 " +
			"cannot connect (derived from OpenSSH's default HostKeyAlgorithms)"
	default:
		return "a stock OpenSSH 10.6+ client still picks " + cleanText(pick) + ": its default HostKeyAlgorithms lists ssh-mldsa44-ed25519 last, " +
			"so default clients authenticate this server classically unless they put it first (HostKeyAlgorithms ^ssh-mldsa44-ed25519) (derived, not observed)"
	}
}

// ObservedHostKeyMarker is appended to the SSH-HOSTKEY-PQ detail when a
// confirming exchange verified the post-quantum host key's signature, and is
// followed by the host key type. The CBOM writer reads it.
const ObservedHostKeyMarker = "; observed: pqprobe offered it first and the server's "

// markObservedHostKey records on SSH-HOSTKEY-PQ that a confirming exchange
// saw the server sign with its post-quantum host key and the signature
// verified: observed use, not only an advertised name.
func markObservedHostKey(rep *check.Report, ex *exchange) {
	if ex == nil || ex.outcome != OutcomeVerified || !(IsPQHostKey(ex.hostKey.Type) || IsExperimentalPQHostKey(ex.hostKey.Type)) {
		return
	}
	for i := range rep.Results {
		if rep.Results[i].ID == "SSH-HOSTKEY-PQ" {
			rep.Results[i].Evidence = check.EvidenceHandshake
			rep.Results[i].Detail += ObservedHostKeyMarker + cleanText(ex.hostKey.Type) +
				" signature over the exchange hash verified"
		}
	}
}

// hostKeyAuth rates SSH server authentication from the advertised host-key
// algorithms. The client's list decides which one is used, so a PQ host key
// next to classical ones is only available; pq needs every offered host key
// to be post-quantum.
func hostKeyAuth(total, pq int) string {
	switch {
	case total == 0:
		return check.AuthUnknown
	case pq == total:
		return check.AuthPQ
	case pq > 0:
		return check.AuthPQAvailable
	}
	return check.AuthClassical
}

// Analyze turns a banner and KEXINIT into check results (exported for tests).
func Analyze(rep *check.Report, banner string, ki *KexInit) {
	rep.Add(check.Result{ID: "SSH-BANNER", Title: "Server banner", Status: check.Info, Detail: cleanText(banner)})

	firstPQ, firstClassic := -1, -1
	var pq []string
	for i, k := range ki.Kex {
		switch {
		case strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-"):
			continue // pseudo-algorithms
		case IsPQKex(k):
			pq = append(pq, k)
			if firstPQ < 0 {
				firstPQ = i
			}
		default:
			if firstClassic < 0 {
				firstClassic = i
			}
		}
	}

	if len(pq) == 0 {
		rep.Add(check.Result{ID: "SSH-KEX-PQ", Title: "Post-quantum hybrid KEX offered", Status: check.Fail,
			Detail: "no ML-KEM or sntrup761 hybrid in the advertised KEX list",
			Fix:    "Upgrade OpenSSH (sntrup761x25519 default since 9.0, mlkem768x25519 default since 10.0) or add mlkem768x25519-sha256 / sntrup761x25519-sha512 to KexAlgorithms."})
		rep.Posture = check.PostureClassical
	} else {
		rep.Add(check.Result{ID: "SSH-KEX-PQ", Title: "Post-quantum hybrid KEX offered", Status: check.Pass,
			Detail: cleanText(strings.Join(pq, ", "))})
		rep.Posture = check.PosturePQ
		// The server's order does not pick the algorithm: the client's list does
		// (RFC 4253 section 7.1). This stays informational; SSH-CLIENT-OUTCOMES
		// shows what clients actually negotiate and sets the posture from it.
		if firstClassic >= 0 && firstClassic < firstPQ {
			rep.Add(check.Result{ID: "SSH-KEX-PQ-FIRST", Title: "PQ hybrid listed before classical KEX", Status: check.Info,
				Detail: "server lists " + cleanText(ki.Kex[firstClassic]) + " before " + cleanText(ki.Kex[firstPQ]) +
					"; informational, the client's preference list decides (see SSH-CLIENT-OUTCOMES)"})
		} else {
			rep.Add(check.Result{ID: "SSH-KEX-PQ-FIRST", Title: "PQ hybrid listed before classical KEX", Status: check.Pass})
		}
	}
	addClientOutcomes(rep, ki)

	var pqHK, expHK []string
	for _, h := range ki.HostKeys {
		if IsExperimentalPQHostKey(h) {
			expHK = append(expHK, h)
		} else if IsPQHostKey(h) {
			pqHK = append(pqHK, h)
		}
	}
	rep.Auth = hostKeyAuth(len(ki.HostKeys), len(pqHK)+len(expHK))
	switch {
	case len(pqHK) > 0:
		rep.Add(check.Result{ID: "SSH-HOSTKEY-PQ", Title: "Post-quantum host key (informational)", Status: check.Pass,
			Detail: cleanText(strings.Join(pqHK, ", ")) + "; " + stockHostKeyNote(ki.HostKeys)})
	case len(expHK) > 0:
		rep.Add(check.Result{ID: "SSH-HOSTKEY-PQ", Title: "Post-quantum host key (informational)", Status: check.Warn,
			Detail: cleanText(strings.Join(expHK, ", ")) + " is the experimental pre-10.6 name; regenerate with OpenSSH >= 10.6 (ssh-mldsa44-ed25519)"})
	default:
		rep.Add(check.Result{ID: "SSH-HOSTKEY-PQ", Title: "Post-quantum host key (informational)", Status: check.Info,
			Detail: "none offered; signatures only need protection against a quantum attacker at connection time, KEX is the priority"})
	}

	if m := openSSHVer.FindStringSubmatch(banner); m != nil {
		major, _ := strconv.Atoi(m[1])
		if major < 9 {
			rep.Add(check.Result{ID: "SSH-VERSION", Title: "OpenSSH version supports PQ KEX by default", Status: check.Fail,
				Detail: "OpenSSH " + m[1] + "." + m[2] + " predates the hybrid KEX defaults (9.0)", Fix: "Upgrade OpenSSH."})
		}
	}

	strict := false
	for _, k := range ki.Kex {
		if strings.HasPrefix(k, "kex-strict-s-v00@openssh.com") {
			strict = true
		}
	}
	st := check.Warn
	detail := "kex-strict not advertised (Terrapin mitigation); not PQ related"
	if strict {
		st, detail = check.Info, "kex-strict advertised"
	}
	rep.Add(check.Result{ID: "SSH-KEX-STRICT", Title: "Strict KEX (Terrapin mitigation)", Status: st, Detail: detail})
	rep.Add(legacyResult(ki))
	defer rep.SetEvidence(check.EvidenceAdvertised)

	cnsa := false
	for _, k := range ki.Kex {
		if strings.HasPrefix(k, "mlkem1024nistp384") {
			cnsa = true
		}
	}
	if cnsa {
		rep.Add(check.Result{ID: "SSH-KEX-NSA-LIST", Title: "Hybrid KEX inside the NSA 2026-12-02 curve guidance (advisory)", Status: check.Pass,
			Detail: "mlkem1024nistp384-sha384 offered: P-384 + ML-KEM-1024"})
	} else if len(pq) > 0 {
		rep.Add(check.Result{ID: "SSH-KEX-NSA-LIST", Title: "Hybrid KEX inside the NSA 2026-12-02 curve guidance (advisory)", Status: check.Info,
			Detail: "no P-384 + ML-KEM-1024 hybrid offered; the offered hybrids use X25519 or P-256, which the advisory tells operators to inventory. " +
				"They hold as long as the PQ part holds. mlkem1024nistp384-sha384 is not present in every OpenSSH build",
			Fix: "Offer mlkem1024nistp384-sha384 where your OpenSSH build has it (check `ssh -Q kex`), after the hybrids your clients already use."})
	}
}
