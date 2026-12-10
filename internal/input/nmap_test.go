package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nmapSample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - mail.example.com" start="1" startstr="x" version="7.95" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1" endtime="2"><status state="up" reason="syn-ack" reason_ttl="0"/>
<address addr="203.0.113.10" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
<hostnames>
<hostname name="mail.example.com" type="user"/>
<hostname name="mx-1.example.net" type="PTR"/>
</hostnames>
<ports><extraports state="closed" count="993"><extrareasons reason="resets" count="993"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" product="OpenSSH" method="probed" conf="10"/></port>
<port protocol="tcp" portid="25"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="smtp" product="Postfix smtpd" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" method="probed" conf="10"/></port>
<port protocol="tcp" portid="143"><state state="closed" reason="reset" reason_ttl="0"/><service name="imap" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="465"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="smtp" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="587"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="submission" method="table" conf="3"/></port>
<port protocol="tcp" portid="993"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="imaps" method="table" conf="3"/></port>
<port protocol="tcp" portid="5432"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="postgresql" method="probed" conf="10"/></port>
<port protocol="udp" portid="53"><state state="open" reason="udp-response" reason_ttl="0"/><service name="domain" method="table" conf="3"/></port>
<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="mysql" method="probed" conf="10"/></port>
<port protocol="tcp" portid="9999"><state state="open" reason="syn-ack" reason_ttl="0"/></port>
</ports>
<times srtt="1" rttvar="1" to="100000"/>
</host>
<host><status state="down" reason="no-response" reason_ttl="0"/><address addr="203.0.113.99" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
<host><status state="up" reason="syn-ack" reason_ttl="0"/><address addr="2001:db8::7" addrtype="ipv6"/>
<hostnames><hostname name="v6-only.example.org." type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port><port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/></port></ports></host>
<host><status state="up"/><address addr="00:11:22:33:44:66" addrtype="mac"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host>
<host><status state="up"/><address addr="203.0.113.20" addrtype="ipv4"/><hostnames><hostname name="ev\u0069l.example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port></ports></host>
<runstats><finished time="2" timestr="x" elapsed="1" summary="x" exit="success"/><hosts up="4" down="1" total="5"/></runstats>
</nmaprun>`

func TestParseNmap(t *testing.T) {
	res, err := ParseNmap(strings.NewReader(nmapSample))
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		// The scan was started with a name: keep it as Host, dial the recorded address.
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 22, Service: "ssh"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 25, Service: "smtp"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 443, Service: "tls"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 465, Service: "tls"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 587, Service: "smtp"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 993, Service: "tls"},
		{Host: "mail.example.com", IP: "203.0.113.10", Port: 5432, Service: "postgres"},
		// Only a reverse-DNS name: connect to the address and send no made-up SNI.
		{Host: "2001:db8::7", Port: 8443, Service: "tls"},
		{Host: "2001:db8::7", Port: 21, Service: "ftp"},
		// A "user" name that cannot be a host name (it has a backslash) is ignored.
		{Host: "203.0.113.20", Port: 22, Service: "ssh"},
		{Host: "203.0.113.20", Port: 443, Service: "tls"},
	}
	if len(res.Targets) != len(want) {
		t.Fatalf("got %d targets, want %d:\n%+v", len(res.Targets), len(want), res.Targets)
	}
	for i := range want {
		if res.Targets[i] != want[i] {
			t.Errorf("target %d: got %+v, want %+v", i, res.Targets[i], want[i])
		}
	}
	// Up hosts: the named one, the IPv6 one, the MAC-only one has no address, the last one.
	if res.Hosts != 3 {
		t.Errorf("Hosts = %d, want 3", res.Hosts)
	}
	// Open TCP ports on those hosts: 10 on the first, 2 on the IPv6 host, 2 on the last.
	if res.Open != 14 {
		t.Errorf("Open = %d, want 14", res.Open)
	}
	skipped := strings.Join(res.Skipped, ", ")
	for _, s := range []string{"mail.example.com:80 (http)", "mail.example.com:3306 (mysql)", "mail.example.com:9999 (unknown)"} {
		if !strings.Contains(skipped, s) {
			t.Errorf("Skipped lacks %q: %s", s, skipped)
		}
	}
	if len(res.Skipped) != 3 {
		t.Errorf("Skipped = %v", res.Skipped)
	}
}

func TestNmapUDPClosedAndDownHostsAreIgnored(t *testing.T) {
	res, err := ParseNmap(strings.NewReader(nmapSample))
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range res.Targets {
		if tg.Port == 53 || tg.Port == 143 || tg.IP == "203.0.113.99" || tg.Host == "203.0.113.99" {
			t.Errorf("target %+v must not be scanned", tg)
		}
	}
}

func TestNmapService(t *testing.T) {
	cases := []struct {
		name, tunnel, want string
		ok                 bool
	}{
		{"ssh", "", "ssh", true},
		{"SSH", "", "ssh", true},
		{"http", "ssl", "tls", true},
		{"smtp", "ssl", "tls", true},
		{"https", "", "tls", true},
		{"https-alt", "", "tls", true},
		{"imaps", "", "tls", true},
		{"pop3s", "", "tls", true},
		{"smtps", "", "tls", true},
		{"ldaps", "", "tls", true},
		{"ftps", "", "tls", true},
		{"ssl", "", "tls", true},
		{"smtp", "", "smtp", true},
		{"submission", "", "smtp", true},
		{"imap", "", "imap", true},
		{"pop3", "", "pop3", true},
		{"ftp", "", "ftp", true},
		{"postgresql", "", "postgres", true},
		{"ms-wbt-server", "", "rdp", true},
		{"http", "", "", false},
		{"mysql", "", "", false},
		{"domain", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		got, ok := nmapService(c.name, c.tunnel)
		if got != c.want || ok != c.ok {
			t.Errorf("nmapService(%q, %q) = %q, %v; want %q, %v", c.name, c.tunnel, got, ok, c.want, c.ok)
		}
	}
}

func TestParseNmapRejectsOtherDocuments(t *testing.T) {
	for name, doc := range map[string]string{
		"html":           `<html><body>hello</body></html>`,
		"other xml":      `<?xml version="1.0"?><scan><host/></scan>`,
		"empty":          ``,
		"not xml":        `203.0.113.10 22 25`,
		"truncated":      `<nmaprun><host><status state="up"/><address addr="203.0.113.1" addrtype="ipv4"/><ports><port protocol="tcp"`,
		"mismatched tag": `<nmaprun><host></nmaprun>`,
		"only a comment": `<!-- nothing -->`,
	} {
		if res, err := ParseNmap(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: want an error, got %+v", name, res)
		} else if strings.ContainsAny(err.Error(), "\x1b\x07") {
			t.Errorf("%s: control character in the error: %q", name, err)
		}
	}
}

func TestParseNmapEmptyScanIsNotAnError(t *testing.T) {
	res, err := ParseNmap(strings.NewReader(`<?xml version="1.0"?><nmaprun scanner="nmap"><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>`))
	if err != nil || len(res.Targets) != 0 || res.Hosts != 0 {
		t.Fatalf("got %+v, %v", res, err)
	}
}

// encoding/xml does not resolve external entities, so a DOCTYPE cannot make the
// parser read a local file.
func TestParseNmapDoesNotResolveEntities(t *testing.T) {
	doc := `<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/hostname">]>
<nmaprun><host><status state="up"/><address addr="203.0.113.5" addrtype="ipv4"/>
<hostnames><hostname name="&x;" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`
	res, err := ParseNmap(strings.NewReader(doc))
	if err == nil {
		// Either the parser refuses the undefined entity or it leaves it alone;
		// what it must never do is use file contents as a host name.
		for _, tg := range res.Targets {
			if tg.Host != "203.0.113.5" {
				t.Fatalf("an entity was resolved into a host name: %+v", tg)
			}
		}
	}
}

func TestReadNmap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.xml")
	if err := os.WriteFile(path, []byte(nmapSample), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := ReadNmap(path, nil)
	if err != nil || len(res.Targets) == 0 {
		t.Fatalf("file: %v", err)
	}
	res, err = ReadNmap("-", strings.NewReader(nmapSample))
	if err != nil || len(res.Targets) == 0 {
		t.Fatalf("stdin: %v", err)
	}
	if _, err := ReadNmap(filepath.Join(t.TempDir(), "missing.xml"), nil); err == nil {
		t.Fatal("a missing file must fail")
	}
}
