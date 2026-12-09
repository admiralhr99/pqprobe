package localcheck

import (
	"context"
	"fmt"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// SSHDOptions selects what `sshd -T` evaluates.
type SSHDOptions struct {
	Config string // -f: configuration file; empty means sshd's default
	Match  string // -C: connection spec for Match blocks, e.g. "user=root,host=h,addr=192.0.2.1"
	// ReadFile reads a host key's .pub file to learn its type; nil skips that.
	ReadFile func(string) ([]byte, error)
}

// sshdPath is where sshd lives when it is not on PATH (it is usually in sbin).
var sshdPaths = []string{"sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"}

// SSHD audits the SSH server's effective configuration as `sshd -T` prints
// it: the configuration after Include files and defaults, and, with a Match
// spec, after the Match blocks that apply to that connection. The remote
// `pqprobe ssh` probe sees what a connection from one place is offered; this
// sees what the server is set to offer and which host keys it has.
func SSHD(ctx context.Context, run sysrun.Runner, o SSHDOptions) *check.Report {
	rep := check.New("sshd-config", "sshd -T")
	rep.Auth = check.AuthUnknown
	args := []string{"-T"}
	if o.Config != "" {
		args = append(args, "-f", o.Config)
		rep.Target = "sshd -T -f " + o.Config
	}
	if o.Match != "" {
		args = append(args, "-C", o.Match)
		rep.Target += " -C " + o.Match
	}
	var out []byte
	exit, err := -1, error(nil)
	for _, bin := range sshdPaths {
		out, exit, err = run.Run(ctx, bin, args...)
		if !notFoundish(exit, err) {
			break
		}
	}
	cfg := parseSSHDT(out)
	if err != nil || exit != 0 || cfg["kexalgorithms"] == nil {
		r := check.Result{ID: "SSHD-CONFIG", Title: "Read the SSH server configuration (sshd -T)", Status: check.Unknown,
			Raw: firstLine(out),
			Fix: "Run as root (sudo pqprobe local --sshd): sshd -T loads the host keys. A host without host keys (macOS with Remote Login off) has no SSH server to check."}
		switch {
		case notFoundish(exit, err):
			r.Detail = "sshd not found"
			r.Fix = "Install OpenSSH server, or point --sshd-config at the configuration of the sshd you run."
		default:
			r.Detail = fmt.Sprintf("sshd -T exited %d without printing a configuration", exit)
		}
		rep.Add(r)
		return rep
	}

	kex := splitList(cfg["kexalgorithms"][0])
	var pq []string
	for _, k := range kex {
		if sshprobe.IsPQKex(k) {
			pq = append(pq, k)
		}
	}
	stock := false
	for _, k := range pq {
		if k == "mlkem768x25519-sha256" || strings.HasPrefix(k, "sntrup761x25519-sha512") {
			stock = true
		}
	}
	switch {
	case len(pq) == 0:
		rep.Posture = check.PostureClassical
		rep.Add(check.Result{ID: "SSHD-KEX", Title: "Post-quantum hybrid KEX in the server's KexAlgorithms", Status: check.Fail,
			Detail: "no ML-KEM or sntrup761 hybrid in the effective KexAlgorithms: " + strings.Join(kex, ","),
			Fix: "Add a hybrid in front of the list in sshd_config, for example:\n    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n" +
				"Check what this build supports with ssh -Q kex, run sshd -t, then reload sshd. Look for a Match block or an Included file that sets KexAlgorithms too."})
	case !stock:
		rep.Posture = check.PosturePartial
		rep.Add(check.Result{ID: "SSHD-KEX", Title: "Post-quantum hybrid KEX in the server's KexAlgorithms", Status: check.Warn,
			Detail: "only " + strings.Join(pq, ", ") + ": stock OpenSSH clients offer mlkem768x25519-sha256 (10.0+) or sntrup761x25519-sha512 (9.0+) and negotiate classical with this server",
			Fix:    "Also allow mlkem768x25519-sha256 (and sntrup761x25519-sha512 for OpenSSH 9.x clients) in KexAlgorithms."})
	default:
		rep.Posture = check.PosturePQ
		rep.Add(check.Result{ID: "SSHD-KEX", Title: "Post-quantum hybrid KEX in the server's KexAlgorithms", Status: check.Pass,
			Detail: strings.Join(pq, ", ") + " allowed; the client's preference decides which method is used"})
	}

	hkAlgs := splitList(first(cfg["hostkeyalgorithms"]))
	var pqHKAlgs []string
	for _, a := range hkAlgs {
		if sshprobe.IsPQHostKey(a) {
			pqHKAlgs = append(pqHKAlgs, a)
		}
	}
	types, unread := hostKeyTypes(cfg["hostkey"], o.ReadFile)
	var pqKeys, classical []string
	for _, t := range types {
		if sshprobe.IsPQHostKey(t) {
			pqKeys = append(pqKeys, t)
		} else {
			classical = append(classical, t)
		}
	}
	hk := check.Result{ID: "SSHD-HOSTKEYS", Title: "Post-quantum host key configured (informational)"}
	switch {
	case len(types) == 0:
		hk.Status = check.Unknown
		hk.Detail = fmt.Sprintf("the type of the %d configured host key(s) could not be read from their .pub files", len(cfg["hostkey"]))
	case len(pqKeys) > 0 && len(pqHKAlgs) == 0:
		hk.Status = check.Warn
		hk.Detail = "a " + strings.Join(pqKeys, ", ") + " host key is configured, but HostKeyAlgorithms allows no post-quantum algorithm, so it is never used"
		hk.Fix = "Add the key's algorithm to HostKeyAlgorithms (check the names with ssh -Q key)."
	case len(pqKeys) > 0:
		hk.Status = check.Pass
		hk.Detail = "host keys: " + strings.Join(types, ", ")
	default:
		hk.Status = check.Info
		hk.Detail = "host keys: " + strings.Join(types, ", ") + "; none post-quantum. Signatures only need to resist a quantum attacker at connection time, so key exchange comes first"
		hk.Fix = "OpenSSH 10.6 and later support ssh-mldsa44-ed25519 host keys; check ssh -Q key on the server before adding one."
	}
	if unread > 0 && len(types) > 0 {
		hk.Detail += fmt.Sprintf(" (%d host key file(s) without a readable .pub)", unread)
	}
	rep.Add(hk)
	switch {
	case len(types) == 0 || unread > 0 && len(pqKeys) == 0:
		rep.Auth = check.AuthUnknown
	case len(pqKeys) > 0 && len(classical) == 0 && unread == 0 && len(pqHKAlgs) > 0:
		rep.Auth = check.AuthPQ
	case len(pqKeys) > 0 && len(pqHKAlgs) > 0:
		rep.Auth = check.AuthPQAvailable
	default:
		rep.Auth = check.AuthClassical
	}

	var pqUser []string
	for _, a := range splitList(first(cfg["pubkeyacceptedalgorithms"])) {
		if sshprobe.IsPQHostKey(a) {
			pqUser = append(pqUser, a)
		}
	}
	ua := check.Result{ID: "SSHD-PUBKEY-PQ", Title: "Post-quantum user keys accepted (informational)", Status: check.Info}
	if len(pqUser) > 0 {
		ua.Detail = "PubkeyAcceptedAlgorithms allows " + strings.Join(pqUser, ", ")
	} else {
		ua.Detail = "PubkeyAcceptedAlgorithms allows no post-quantum user key type"
	}
	rep.Add(ua)

	if o.Match == "" {
		rep.Note("Global configuration only: Match blocks apply per connection; pass --sshd-match user=U,host=H,addr=A to evaluate one.")
	}
	rep.SetEvidence(check.EvidenceConfigured)
	return rep
}

// parseSSHDT reads `sshd -T` output into lowercased keys; a key that repeats
// (HostKey) keeps every value. Some builds print the keywords capitalised.
func parseSSHDT(out []byte) map[string][]string {
	cfg := map[string][]string{}
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		cfg[k] = append(cfg[k], strings.TrimSpace(v))
	}
	return cfg
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// hostKeyTypes reads the key type from each host key's .pub file. The
// private key is never read.
func hostKeyTypes(files []string, read func(string) ([]byte, error)) (types []string, unread int) {
	for _, f := range files {
		if read == nil {
			unread++
			continue
		}
		b, err := read(f + ".pub")
		fields := strings.Fields(string(b))
		if err != nil || len(fields) < 2 {
			unread++
			continue
		}
		types = append(types, fields[0])
	}
	return types, unread
}
