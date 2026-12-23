package input

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/safetext"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// NmapResult is what an Nmap XML file yielded.
type NmapResult struct {
	Targets []Target
	Hosts   int      // hosts that were up
	Open    int      // open TCP ports on those hosts
	Skipped []string // open TCP ports whose service pqprobe cannot probe, as "host:port (service)"
}

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addresses []struct {
		Addr string `xml:"addr,attr"`
	} `xml:"address"`
	Hostnames []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		ID       int    `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name   string `xml:"name,attr"`
			Tunnel string `xml:"tunnel,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

// nmapTLS are the Nmap service names for TLS from the first byte. A service that
// Nmap probed and found wrapped in TLS has tunnel="ssl" whatever its name.
var nmapTLS = map[string]bool{
	"https": true, "https-alt": true, "ssl": true, "imaps": true, "pop3s": true, "smtps": true,
	"submissions": true, "ldaps": true, "ftps": true, "nntps": true, "telnets": true,
}

// nmapService maps the service Nmap named for an open port to a service of
// pqprobe: ssh, TLS from the first byte, or a STARTTLS protocol.
func nmapService(name, tunnel string) (string, bool) {
	name, tunnel = strings.ToLower(name), strings.ToLower(tunnel)
	switch {
	case name == "ssh":
		return ServiceSSH, true
	case tunnel == "ssl", nmapTLS[name]:
		return ServiceTLS, true
	}
	switch name {
	case "smtp", "submission":
		return string(starttls.SMTP), true
	case "imap":
		return string(starttls.IMAP), true
	case "pop3":
		return string(starttls.POP3), true
	case "ftp":
		return string(starttls.FTP), true
	case "postgresql", "postgres":
		return string(starttls.Postgres), true
	case "ms-wbt-server", "rdp": // Nmap's name for RDP
		return string(starttls.RDP), true
	case "openvpn":
		return ServiceOpenVPNTCP, true
	}
	return "", false
}

// nmapUDPService maps an open UDP port's Nmap service name to the UDP
// services pqprobe probes: OpenVPN and IKE (Nmap calls IKE isakmp).
func nmapUDPService(name string) (string, bool) {
	switch strings.ToLower(name) {
	case "openvpn":
		return ServiceOpenVPN, true
	case "isakmp", "ipsec-nat-t", "nat-t-ike":
		return ServiceIKE, true
	}
	return "", false
}

// ParseNmap reads the XML that nmap -oX writes. Every open TCP port whose
// service pqprobe can probe becomes a target; the others are listed in Skipped
// so a gap in coverage is visible.
//
// A target dials the address Nmap recorded. When the scan was started with a
// host name, the name is kept as Host (and so as the server name), because the
// address alone would not reach the right virtual host. Names that Nmap found
// through reverse DNS are not used: they say nothing about what the server
// expects as SNI.
//
// The file is read as a stream, so a scan of any size fits. encoding/xml does
// not expand entities, so a hostile file cannot make it read other files.
func ParseNmap(r io.Reader) (*NmapResult, error) {
	dec := xml.NewDecoder(r)
	res := &NmapResult{}
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("nmap XML: %s", safetext.Clean(err.Error(), 200))
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !root {
			if se.Name.Local != "nmaprun" {
				return nil, fmt.Errorf("not an Nmap XML file: the root element is %s, want nmaprun", quote(se.Name.Local))
			}
			root = true
			continue
		}
		if se.Name.Local != "host" {
			continue
		}
		var h nmapHost
		if err := dec.DecodeElement(&h, &se); err != nil {
			return nil, fmt.Errorf("nmap XML: %s", safetext.Clean(err.Error(), 200))
		}
		res.addHost(&h)
	}
	if !root {
		return nil, errors.New("not an Nmap XML file: no nmaprun element")
	}
	res.Targets = Dedupe(res.Targets)
	return res, nil
}

func (res *NmapResult) addHost(h *nmapHost) {
	if h.Status.State != "" && h.Status.State != "up" {
		return
	}
	var v4, v6 string
	for _, a := range h.Addresses {
		ip := net.ParseIP(a.Addr) // MAC addresses do not parse
		switch {
		case ip == nil:
		case ip.To4() != nil && v4 == "":
			v4 = ip.String()
		case ip.To4() == nil && v6 == "":
			v6 = ip.String()
		}
	}
	addr := v4
	if addr == "" {
		addr = v6
	}
	if addr == "" {
		return // nothing to connect to
	}
	name := ""
	for _, hn := range h.Hostnames {
		n := strings.TrimSuffix(hn.Name, ".")
		if hn.Type == "user" && validHost(n) == nil && net.ParseIP(n) == nil {
			name = n
			break
		}
	}
	res.Hosts++
	label := addr
	if name != "" {
		label = name
	}
	for _, p := range h.Ports {
		if p.State.State != "open" || p.ID < 1 || p.ID > 65535 {
			continue
		}
		if p.Protocol == "udp" {
			// UDP ports become targets only for the services pqprobe probes
			// over UDP; the rest of a UDP scan is not listed as skipped.
			if svc, ok := nmapUDPService(p.Service.Name); ok {
				t := Target{Host: addr, Port: p.ID, Service: svc}
				if name != "" {
					t.Host, t.IP = name, addr
				}
				res.Targets = append(res.Targets, t)
			}
			continue
		}
		if p.Protocol != "tcp" {
			continue
		}
		res.Open++
		svc, ok := nmapService(p.Service.Name, p.Service.Tunnel)
		if !ok {
			shown := safetext.Clean(p.Service.Name, 30)
			if shown == "" {
				shown = "unknown"
			}
			res.Skipped = append(res.Skipped, fmt.Sprintf("%s:%d (%s)", label, p.ID, shown))
			continue
		}
		t := Target{Host: addr, Port: p.ID, Service: svc}
		if name != "" {
			t.Host, t.IP = name, addr
		}
		res.Targets = append(res.Targets, t)
	}
}

// ReadNmap reads an Nmap XML file; "-" reads stdin.
func ReadNmap(path string, stdin io.Reader) (*NmapResult, error) {
	if path == "-" {
		return ParseNmap(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseNmap(f)
}
