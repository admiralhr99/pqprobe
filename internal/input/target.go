// Package input turns command-line arguments, target files and Nmap XML into
// scan targets.
package input

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/admiralhr99/pqprobe/internal/safetext"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// Services other than the STARTTLS protocols, which are named by starttls.Protocol.
const (
	ServiceTLS        = "tls" // TLS from the first byte
	ServiceSSH        = "ssh"
	ServiceOpenVPN    = "openvpn"     // OpenVPN over UDP: TLS inside the control channel
	ServiceOpenVPNTCP = "openvpn-tcp" // OpenVPN over TCP
	ServiceIKE        = "ike"         // IKEv2 over UDP (500, or 4500 with the non-ESP marker)
)

// Target is one thing to scan.
type Target struct {
	Host    string // name or address to connect to; for TLS also the default server name
	Port    int
	Service string // ServiceTLS, ServiceSSH or a starttls.Protocol name
	SNI     string // TLS server name when it differs from Host
	IP      string // connect to this address instead of resolving Host (Nmap import, --all-ips)
	Line    int    // 1-based line of the target file that listed it; 0 otherwise
}

// StartTLS returns the in-band upgrade protocol of the target, or "".
func (t Target) StartTLS() starttls.Protocol {
	p, err := starttls.Parse(t.Service)
	if err != nil {
		return ""
	}
	return p
}

// String renders the target in the syntax ParseTarget reads, with the server
// name and address appended when they are set.
func (t Target) String() string {
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	s := host + ":" + strconv.Itoa(t.Port) + ":" + t.Service
	if t.SNI != "" {
		s += " sni=" + t.SNI
	}
	if t.IP != "" {
		s += " ip=" + t.IP
	}
	return s
}

// implicitTLS maps the service names that mean TLS from the first byte to the
// port they conventionally use.
var implicitTLS = map[string]int{"tls": 443, "https": 443, "imaps": 993, "pop3s": 995, "smtps": 465, "ftps": 990, "ldaps": 636}

// service resolves a service name of the target syntax to a canonical service
// and its default port.
func service(name string) (svc string, port int, ok bool) {
	name = strings.ToLower(name)
	if p, ok := implicitTLS[name]; ok {
		return ServiceTLS, p, true
	}
	switch name {
	case ServiceSSH:
		return ServiceSSH, 22, true
	case ServiceOpenVPN, "openvpn-udp":
		return ServiceOpenVPN, 1194, true
	case ServiceOpenVPNTCP:
		return ServiceOpenVPNTCP, 1194, true
	case ServiceIKE, "ikev2", "isakmp", "ipsec":
		return ServiceIKE, 500, true
	}
	if p, err := starttls.Parse(name); err == nil {
		return string(p), p.DefaultPort(), true
	}
	return "", 0, false
}

// inferred is the service of a target that names none: the port decides.
func inferred(port int) string {
	switch port {
	case 22:
		return ServiceSSH
	case 1194:
		return ServiceOpenVPN
	case 500, 4500:
		return ServiceIKE
	}
	if p, ok := starttls.ForPort(port); ok {
		return string(p)
	}
	return ServiceTLS
}

// quote renders untrusted input for an error message: cleaned, capped, quoted.
func quote(s string) string { return strconv.Quote(safetext.Clean(s, 120)) }

// validHost rejects what cannot be a host name or address: empty strings,
// spaces, control characters and the characters that give a URL its structure.
func validHost(h string) error {
	if h == "" {
		return errors.New("empty host")
	}
	if len(h) > 255 {
		return errors.New("host name too long")
	}
	for _, r := range h {
		if unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(`/\@?#`, r) {
			return fmt.Errorf("invalid character %+q in the host", r)
		}
	}
	return nil
}

// ParseTarget parses "host", "host:port", "host:port:service", "host:service",
// "[v6]:port[:service]" and "scheme://host[:port][/path]".
//
// Services are tls (https), ssh, smtp, imap, pop3, ftp, postgres (postgresql),
// rdp, openvpn (UDP), openvpn-tcp and ike; the STARTTLS protocols upgrade
// in-band, tls means TLS from the first byte, and imaps, pop3s, smtps, ftps and
// ldaps are names for tls on their usual ports. Without a service the port
// decides: 22 is ssh, 25 and 587 smtp, 143 imap, 110 pop3, 21 ftp, 5432
// postgres, 3389 rdp, 1194 openvpn, 500 and 4500 ike, and everything else tls.
// Without a port the service's default port is used, or 443.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	if strings.Contains(s, "://") {
		return parseURL(s)
	}
	var host, rest string
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return Target{}, fmt.Errorf("target %s: missing ]", quote(s))
		}
		host, rest = s[1:end], strings.TrimPrefix(s[end+1:], ":")
	case strings.Count(s, ":") > 2:
		return Target{}, fmt.Errorf("target %s: bracket IPv6 literals, e.g. [2001:db8::1]:443", quote(s))
	default:
		host, rest, _ = strings.Cut(s, ":")
	}
	if err := validHost(host); err != nil {
		return Target{}, fmt.Errorf("target %s: %w", quote(s), err)
	}
	t := Target{Host: host, Port: 443}
	portStr, svc, _ := strings.Cut(rest, ":")
	explicitPort := false
	if portStr != "" {
		if n, err := strconv.Atoi(portStr); err == nil {
			if n < 1 || n > 65535 {
				return Target{}, fmt.Errorf("target %s: invalid port %s", quote(s), quote(portStr))
			}
			t.Port, explicitPort = n, true
		} else if _, _, ok := service(portStr); ok && svc == "" {
			svc = portStr // "host:smtp": a service name where the port would be
		} else {
			return Target{}, fmt.Errorf("target %s: invalid port %s", quote(s), quote(portStr))
		}
	}
	if svc == "" {
		t.Service = inferred(t.Port)
		return t, nil
	}
	name, port, ok := service(svc)
	if !ok {
		return Target{}, fmt.Errorf("target %s: unknown service %s (use tls, ssh, openvpn, openvpn-tcp, ike or one of %s)", quote(s), quote(svc), protocolNames())
	}
	t.Service = name
	if !explicitPort {
		t.Port = port
	}
	return t, nil
}

func protocolNames() string {
	var n []string
	for _, p := range starttls.Protocols() {
		n = append(n, string(p))
	}
	return strings.Join(n, ", ")
}

// urlServices maps URL schemes to a service and the port a URL without one uses.
var urlServices = map[string]struct {
	svc  string
	port int
}{
	"https":       {ServiceTLS, 443},
	"ssh":         {ServiceSSH, 22},
	"smtp":        {string(starttls.SMTP), 25},
	"imap":        {string(starttls.IMAP), 143},
	"pop3":        {string(starttls.POP3), 110},
	"ftp":         {string(starttls.FTP), 21},
	"postgres":    {string(starttls.Postgres), 5432},
	"postgresql":  {string(starttls.Postgres), 5432},
	"rdp":         {string(starttls.RDP), 3389},
	"smtps":       {ServiceTLS, 465},
	"imaps":       {ServiceTLS, 993},
	"pop3s":       {ServiceTLS, 995},
	"ftps":        {ServiceTLS, 990},
	"ldaps":       {ServiceTLS, 636},
	"openvpn":     {ServiceOpenVPN, 1194},
	"openvpn+udp": {ServiceOpenVPN, 1194},
	"openvpn+tcp": {ServiceOpenVPNTCP, 1194},
	"ike":         {ServiceIKE, 500},
	"ikev2":       {ServiceIKE, 500},
}

// parseURL reads a target written as a URL, the way other tools list hosts.
// Credentials, path, query and fragment are ignored and never echoed.
func parseURL(s string) (Target, error) {
	u, err := url.Parse(s)
	if err != nil {
		return Target{}, errors.New("invalid URL syntax")
	}
	scheme := strings.ToLower(u.Scheme)
	m, ok := urlServices[scheme]
	if !ok {
		if scheme == "http" {
			return Target{}, fmt.Errorf("URL %s: http carries no TLS; use https://", quote(u.Redacted()))
		}
		return Target{}, fmt.Errorf("URL %s: unknown scheme %s", quote(u.Redacted()), quote(scheme))
	}
	if err := validHost(u.Hostname()); err != nil {
		return Target{}, fmt.Errorf("URL %s: %w", quote(u.Redacted()), err)
	}
	t := Target{Host: u.Hostname(), Port: m.port, Service: m.svc}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, fmt.Errorf("URL %s: invalid port %s", quote(u.Redacted()), quote(p))
		}
		t.Port = n
	}
	return t, nil
}

// Dedupe drops repeated targets, keeping the first of each.
func Dedupe(ts []Target) []Target {
	seen := make(map[string]bool, len(ts))
	out := make([]Target, 0, len(ts))
	for _, t := range ts {
		k := strings.ToLower(t.Host) + "|" + t.IP + "|" + strconv.Itoa(t.Port) + "|" + t.Service + "|" + strings.ToLower(t.SNI)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, t)
	}
	return out
}

const (
	maxLine       = 1 << 20 // longest accepted line of a target file
	maxListErrors = 10      // errors reported before the rest is summarised
)

// ParseList reads one target per line. A line is a target, optionally followed
// by the server name to send as SNI, separated by spaces, tabs or a comma. "#"
// starts a comment; blank lines are skipped. name is only used in errors.
//
// A bad line is an error: silently dropping a host from a scan would make it
// look clean. Every bad line is reported, up to a limit.
func ParseList(r io.Reader, name string) ([]Target, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	var out []Target
	var errs []string
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(fields) == 0 {
			continue
		}
		t, err := parseFields(fields)
		if err != nil {
			if len(errs) < maxListErrors {
				errs = append(errs, fmt.Sprintf("line %d: %v", n, err))
			} else if len(errs) == maxListErrors {
				errs = append(errs, "more bad lines follow")
			}
			continue
		}
		t.Line = n
		out = append(out, t)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: line %d: %w", name, n+1, err)
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s: %s", name, strings.Join(errs, "; "))
	}
	return Dedupe(out), nil
}

func parseFields(f []string) (Target, error) {
	if len(f) > 2 {
		return Target{}, fmt.Errorf("%d columns, want a target and an optional SNI", len(f))
	}
	t, err := ParseTarget(f[0])
	if err != nil {
		return Target{}, err
	}
	if len(f) == 2 {
		if t.Service == ServiceSSH {
			return Target{}, fmt.Errorf("an SNI column on the ssh target %s has no meaning", quote(f[0]))
		}
		if err := validHost(f[1]); err != nil {
			return Target{}, fmt.Errorf("SNI %s: %w", quote(f[1]), err)
		}
		if strings.ContainsAny(f[1], ":[]") {
			return Target{}, fmt.Errorf("SNI %s: a server name has no port or brackets", quote(f[1]))
		}
		t.SNI = f[1]
	}
	return t, nil
}

// ReadFile reads a target list from path; "-" reads stdin.
func ReadFile(path string, stdin io.Reader) ([]Target, error) {
	if path == "-" {
		return ParseList(stdin, "stdin")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseList(f, path)
}
