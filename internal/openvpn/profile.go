// Package openvpn reads OpenVPN 2.x configuration files and carries TLS
// probes over OpenVPN's control channel.
//
// OpenVPN's post-quantum standing is decided in its control channel, a TLS
// session carried inside OpenVPN packets: the key-exchange group comes from
// the TLS library (X25519MLKEM768 by default with OpenSSL 3.5 or later) unless
// tls-groups overrides it, and the data-channel keys are derived from that
// session. The audit reads the options that decide it; the Dialer lets the TLS
// probes read what a server actually negotiates.
package openvpn

import (
	"bufio"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// Directive is one option line of a configuration file.
type Directive struct {
	Name string
	Args []string
	Line int // 1-based
}

// Profile is a parsed configuration file: a client profile (.ovpn) or a
// server configuration.
type Profile struct {
	Path       string // as given; directory of relative file references
	Directives []Directive
	// Inline holds the <tag>...</tag> blocks by tag name. They hold key
	// material and are never printed.
	Inline map[string]string
}

// maxProfile caps what is read from one configuration file.
const maxProfile = 1 << 20

// ParseProfile reads OpenVPN configuration syntax: one option per line, "#"
// and ";" start comments, arguments may be quoted, and <tag>...</tag> blocks
// hold inline files.
func ParseProfile(r io.Reader, path string) (*Profile, error) {
	p := &Profile{Path: path, Inline: map[string]string{}}
	sc := bufio.NewScanner(io.LimitReader(r, maxProfile))
	sc.Buffer(make([]byte, 64*1024), maxProfile)
	lineNo, block, blockLine := 0, "", 0
	var body strings.Builder
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if block != "" {
			if strings.EqualFold(raw, "</"+block+">") {
				p.Inline[block] = body.String()
				block = ""
				body.Reset()
				continue
			}
			body.WriteString(raw)
			body.WriteByte('\n')
			continue
		}
		if raw == "" || raw[0] == '#' || raw[0] == ';' {
			continue
		}
		if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") && !strings.HasPrefix(raw, "</") {
			block, blockLine = strings.ToLower(strings.Trim(raw, "<>")), lineNo
			continue
		}
		fields, err := splitArgs(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(strings.TrimPrefix(fields[0], "--"))
		p.Directives = append(p.Directives, Directive{Name: name, Args: fields[1:], Line: lineNo})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if block != "" {
		return nil, fmt.Errorf("line %d: <%s> is never closed", blockLine, safetext.Clean(block, 40))
	}
	return p, nil
}

// splitArgs splits an option line into words, honouring single and double
// quotes and backslash escapes, and dropping a trailing comment.
func splitArgs(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inWord, quote := false, byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				c = s[i]
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		case (c == '#' || c == ';') && !inWord:
			i = len(s)
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}

// Last returns the last occurrence of an option (OpenVPN lets a later line
// override an earlier one), or nil.
func (p *Profile) Last(name string) *Directive {
	for i := len(p.Directives) - 1; i >= 0; i-- {
		if p.Directives[i].Name == name {
			return &p.Directives[i]
		}
	}
	return nil
}

// All returns every occurrence of an option, in file order.
func (p *Profile) All(name string) []Directive {
	var out []Directive
	for _, d := range p.Directives {
		if d.Name == name {
			out = append(out, d)
		}
	}
	return out
}

// Has reports whether an option or an inline block of that name is present.
func (p *Profile) Has(name string) bool {
	_, inline := p.Inline[name]
	return inline || p.Last(name) != nil
}

// IsClient reports whether the file configures a client.
func (p *Profile) IsClient() bool {
	return p.Has("client") || p.Has("tls-client") || p.Has("remote")
}

// File returns the content of a file option: the inline block of that name,
// or the file its first argument names, relative to the profile's directory.
// ok is false when the option is absent; err is set when the file cannot be
// read.
func (p *Profile) File(name string) (content string, ok bool, err error) {
	if s, in := p.Inline[name]; in {
		return s, true, nil
	}
	d := p.Last(name)
	if d == nil || len(d.Args) == 0 {
		return "", false, nil
	}
	if d.Args[0] == "[inline]" {
		return "", true, fmt.Errorf("%s [inline] has no <%s> block", name, name)
	}
	f := d.Args[0]
	if !filepath.IsAbs(f) && p.Path != "" && p.Path != "-" {
		f = filepath.Join(filepath.Dir(p.Path), f)
	}
	b, err := readCapped(f)
	if err != nil {
		return "", true, err
	}
	return string(b), true, nil
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxProfile))
}

// Remote is one server endpoint of a client profile.
type Remote struct {
	Host  string
	Port  int
	Proto string // "udp" or "tcp"
	Line  int    // line of the remote option
}

// Remotes lists the remote options of a client profile, with the port and
// proto options as defaults (1194/udp when absent).
func (p *Profile) Remotes() []Remote {
	defPort, defProto := 1194, "udp"
	if d := p.Last("port"); d != nil && len(d.Args) > 0 {
		if n, err := strconv.Atoi(d.Args[0]); err == nil && n > 0 && n < 65536 {
			defPort = n
		}
	}
	if d := p.Last("rport"); d != nil && len(d.Args) > 0 {
		if n, err := strconv.Atoi(d.Args[0]); err == nil && n > 0 && n < 65536 {
			defPort = n
		}
	}
	if d := p.Last("proto"); d != nil && len(d.Args) > 0 {
		defProto = normProto(d.Args[0])
	}
	var out []Remote
	for _, d := range p.All("remote") {
		if len(d.Args) == 0 {
			continue
		}
		r := Remote{Host: d.Args[0], Port: defPort, Proto: defProto, Line: d.Line}
		if len(d.Args) > 1 {
			if n, err := strconv.Atoi(d.Args[1]); err == nil && n > 0 && n < 65536 {
				r.Port = n
			}
		}
		if len(d.Args) > 2 {
			r.Proto = normProto(d.Args[2])
		}
		out = append(out, r)
	}
	return out
}

// normProto maps udp4, udp6, tcp-client, tcp4-client and friends to udp or tcp.
func normProto(s string) string {
	if strings.HasPrefix(strings.ToLower(s), "tcp") {
		return "tcp"
	}
	return "udp"
}

// CAPool returns the certificates of the ca option as a pool, or nil when the
// option is absent or holds no certificate.
func (p *Profile) CAPool() *x509.CertPool {
	s, ok, err := p.File("ca")
	if !ok || err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(s)) {
		return nil
	}
	return pool
}
