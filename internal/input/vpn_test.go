package input

import (
	"strings"
	"testing"
)

func TestVPNTargets(t *testing.T) {
	good := map[string]Target{
		"vpn.example.com:1194":              {Host: "vpn.example.com", Port: 1194, Service: ServiceOpenVPN},
		"vpn.example.com:443:openvpn-tcp":   {Host: "vpn.example.com", Port: 443, Service: ServiceOpenVPNTCP},
		"vpn.example.com:openvpn":           {Host: "vpn.example.com", Port: 1194, Service: ServiceOpenVPN},
		"openvpn://vpn.example.com":         {Host: "vpn.example.com", Port: 1194, Service: ServiceOpenVPN},
		"openvpn+udp://vpn.example.com:53":  {Host: "vpn.example.com", Port: 53, Service: ServiceOpenVPN},
		"openvpn+tcp://vpn.example.com:443": {Host: "vpn.example.com", Port: 443, Service: ServiceOpenVPNTCP},
		"gw.example.com:500":                {Host: "gw.example.com", Port: 500, Service: ServiceIKE},
		"gw.example.com:4500":               {Host: "gw.example.com", Port: 4500, Service: ServiceIKE},
		"gw.example.com:isakmp":             {Host: "gw.example.com", Port: 500, Service: ServiceIKE},
		"ike://gw.example.com":              {Host: "gw.example.com", Port: 500, Service: ServiceIKE},
		"ikev2://[2001:db8::5]:4500":        {Host: "2001:db8::5", Port: 4500, Service: ServiceIKE},
	}
	for in, want := range good {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", in, got, err, want)
		}
	}
	if _, err := ParseTarget("vpn.example.com:1194:wireguard"); err == nil || !strings.Contains(err.Error(), "openvpn") {
		t.Errorf("unknown service error should list openvpn: %v", err)
	}
}

func TestNmapVPNPorts(t *testing.T) {
	doc := `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="198.51.100.4" addrtype="ipv4"/>
<ports>
<port protocol="udp" portid="1194"><state state="open"/><service name="openvpn"/></port>
<port protocol="udp" portid="500"><state state="open"/><service name="isakmp"/></port>
<port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
<port protocol="udp" portid="4500"><state state="open|filtered"/><service name="nat-t-ike"/></port>
<port protocol="tcp" portid="1194"><state state="open"/><service name="openvpn"/></port>
</ports></host></nmaprun>`
	res, err := ParseNmap(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{Host: "198.51.100.4", Port: 1194, Service: ServiceOpenVPN},
		{Host: "198.51.100.4", Port: 500, Service: ServiceIKE},
		{Host: "198.51.100.4", Port: 1194, Service: ServiceOpenVPNTCP},
	}
	if len(res.Targets) != len(want) {
		t.Fatalf("targets %+v", res.Targets)
	}
	for i := range want {
		if res.Targets[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, res.Targets[i], want[i])
		}
	}
	if res.Open != 1 || len(res.Skipped) != 0 {
		t.Errorf("open %d skipped %v: UDP ports are neither counted nor listed", res.Open, res.Skipped)
	}
}
