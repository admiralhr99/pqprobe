package localcheck

import (
	"context"
	"regexp"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

// openvpnPaths are tried when openvpn is not on PATH: package managers put it
// in an sbin directory, which a user's PATH often lacks.
var openvpnPaths = []string{"/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/sbin/openvpn"}

var (
	reOpenVPN    = regexp.MustCompile(`OpenVPN (\d+)\.(\d+)(?:\.(\d+))?`)
	reOVPNCrypto = regexp.MustCompile(`library versions:\s*(OpenSSL|LibreSSL|mbed TLS|wolfSSL)\s+(\d+)\.(\d+)`)
)

// openvpnVersion runs openvpn --version, which exits with status 1 even when
// it works, and returns its output, or nil when there is no openvpn.
func openvpnVersion(ctx context.Context, run sysrun.Runner) []byte {
	for _, bin := range append([]string{"openvpn"}, openvpnPaths...) {
		out, exit, err := run.Run(ctx, bin, "--version")
		if notFoundish(exit, err) || !reOpenVPN.Match(out) {
			continue
		}
		return out
	}
	return nil
}

// openvpnResult rates the OpenVPN 2.x binary by the TLS library it links:
// OpenVPN takes its TLS key-exchange groups from that library unless the
// tls-groups option overrides them, so OpenSSL 3.5 or later gives the control
// channel X25519MLKEM768 by default. The data-channel keys come from that TLS
// session, so the group protects both channels.
func openvpnResult(out []byte) (check.Result, bool) {
	m := reOpenVPN.FindStringSubmatch(string(out))
	if m == nil {
		return check.Result{}, false
	}
	ver := m[1] + "." + m[2]
	if m[3] != "" {
		ver += "." + m[3]
	}
	r := check.Result{ID: "LOCAL-OPENVPN", Title: "OpenVPN", Detail: "OpenVPN " + ver}
	logLine := ""
	if ge(atoiOrZero(m[1]), atoiOrZero(m[2]), 2, 7) {
		logLine = "; it logs the negotiated group as \"key agreement: ...\""
	}
	c := reOVPNCrypto.FindStringSubmatch(string(out))
	if c == nil {
		r.Status = check.Unknown
		r.Detail += ": the TLS library could not be read from openvpn --version"
		return r, true
	}
	lib := c[1] + " " + c[2] + "." + c[3]
	maj, min := atoiOrZero(c[2]), atoiOrZero(c[3])
	r.Detail += " with " + lib
	switch {
	case c[1] == "OpenSSL" && ge(maj, min, 3, 5):
		r.Status = check.Pass
		r.Detail += ": the control channel offers X25519MLKEM768 by default, unless tls-groups leaves it out" + logLine
	case c[1] == "OpenSSL":
		r.Status = check.Fail
		r.Detail += ": no ML-KEM hybrid groups before OpenSSL 3.5, so the control channel (and the data-channel keys derived from it) is classical"
		r.Fix = "Use an OpenVPN build linked against OpenSSL >= 3.5 (Debian 13, Ubuntu 26.04, RHEL 9.7+/10, Homebrew), on both ends."
	case c[1] == "LibreSSL" && ge(maj, min, 4, 3):
		r.Status = check.Info
		r.Detail += ": LibreSSL 4.3 added the X25519MLKEM768 key share (per its release notes; not verified here); set tls-groups to include it if it is not used"
	default:
		r.Status = check.Warn
		r.Detail += ": pqprobe knows of no ML-KEM hybrid groups for OpenVPN with this library"
		r.Fix = "Use an OpenVPN build linked against OpenSSL >= 3.5 where the control channel must be post-quantum, or check the library's release notes for X25519MLKEM768."
	}
	if strings.Contains(string(out), "[SSL (OpenSSL)]") && c[1] != "OpenSSL" {
		r.Detail += " (built with the OpenSSL API)"
	}
	return r, true
}
