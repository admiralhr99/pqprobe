package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/openvpn"
)

func TestOpenVPNCommandAudits(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(conf, []byte("client\nremote vpn.example.com 1194\ntls-groups X25519:secp256r1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, a, err := runApp(t, "openvpn", "--json", conf)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Reports []check.Report `json:"reports"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(doc.Reports) != 1 || doc.Reports[0].Service != "openvpn-conf" || doc.Reports[0].Posture != check.PostureClassical {
		t.Fatalf("%+v", doc.Reports)
	}
	if r := a.reports[0]; r.Origin == nil || r.Origin.File != conf {
		t.Fatalf("origin %+v", r.Origin)
	}
	if _, _, _, err := runApp(t, "ovpn", filepath.Join(dir, "missing.ovpn")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestNISTNote(t *testing.T) {
	for _, c := range []struct {
		svc  string
		p    check.Posture
		want bool
	}{{"tls", check.PostureClassical, true}, {"ike", check.PostureClassical, true}, {"ssh", check.PosturePQ, false}, {"wireguard-conf", check.PostureClassical, false}} {
		r := check.New(c.svc, "x")
		r.Posture = c.p
		addNISTNote(r)
		got := len(r.Notes) == 1 && strings.Contains(r.Notes[0], "NIST IR 8547")
		if got != c.want {
			t.Errorf("%s %s: notes %q", c.svc, c.p, r.Notes)
		}
	}
}

func TestIKERequireDrivesExit(t *testing.T) {
	r := check.New("ike", "gw:500")
	r.Posture = check.PosturePQ
	r.Add(check.Result{ID: "IKE-REQUIRE", Status: check.Fail})
	if got := exitFor([]*check.Report{r}, "none"); got != ExitThreshold {
		t.Fatalf("exit %d", got)
	}
	r.Results[0].Status = check.Unknown
	if got := exitFor([]*check.Report{r}, "none"); got != ExitUnknown {
		t.Fatalf("exit %d", got)
	}
}

func TestIKEOverSOCKSIsRefused(t *testing.T) {
	out, _, a, err := runApp(t, "ike", "--json", "--socks5", "127.0.0.1:1", "--require", "hybrid", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "SOCKS5 proxy") || !strings.Contains(out, `"status": "unknown"`) {
		t.Fatalf("%s", out)
	}
	if got := exitFor(a.reports, "none"); got != ExitUnknown {
		t.Fatalf("proxied ike with --require exited %d, want %d", got, ExitUnknown)
	}
}

func TestOpenVPNLiveRequireOnEarlyReturn(t *testing.T) {
	dir := t.TempDir()
	noRemote := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(noRemote, []byte("tls-server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, a, err := runApp(t, "openvpn", "--live", "--require", "hybrid", noRemote)
	if err != nil {
		t.Fatal(err)
	}
	if got := exitFor(a.reports, "none"); got != ExitUnknown {
		t.Fatalf("live openvpn without remote exited %d, want %d", got, ExitUnknown)
	}
	// A profile whose tls-crypt key cannot be read: no probe, so unknown too.
	badKey := filepath.Join(dir, "bad.ovpn")
	if err := os.WriteFile(badKey, []byte("client\nremote 192.0.2.1\n<tls-crypt>\nnot a key\n</tls-crypt>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, a, err = runApp(t, "openvpn", "--live", "--require", "cnsa2", badKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := exitFor(a.reports, "none"); got != ExitUnknown {
		t.Fatalf("live openvpn with an unusable key exited %d, want %d", got, ExitUnknown)
	}
	if r := a.reports[len(a.reports)-1].Find("TLS-REQUIRE"); r == nil || r.Title != "Required: CNSA 2.0 (transitional)" {
		t.Fatalf("title: %+v", r)
	}
}

func TestSessionResult(t *testing.T) {
	st := &openvpn.Stats{}
	st.NoReset.Add(2)
	if r := sessionResult(st, "udp", "tls-crypt"); r.Status != check.Unknown || !strings.Contains(r.Detail, "tls-crypt key") {
		t.Fatalf("%+v", r)
	}
	st.Opened.Add(1)
	if r := sessionResult(st, "udp", ""); r.Status != check.Pass || !strings.Contains(r.Detail, "1 of 3") {
		t.Fatalf("%+v", r)
	}
}

func TestOpenVPNRequireNeedsLive(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(conf, []byte("client\nremote vpn.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := runApp(t, "openvpn", "--require", "hybrid", conf); err == nil || !strings.Contains(err.Error(), "--live") {
		t.Fatalf("--require without --live: %v", err)
	}
}

func TestWeakPassMarksSASelected(t *testing.T) {
	if !weakPass(check.Result{Status: check.Pass, Evidence: check.EvidenceSASelected}) {
		t.Fatal("an IKE pass from the SA selection alone is a weak pass")
	}
	if weakPass(check.Result{Status: check.Pass, Evidence: check.EvidenceHandshake}) {
		t.Fatal("a completed handshake is not a weak pass")
	}
}
