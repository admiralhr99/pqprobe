package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/input"
)

// fakeResolver answers --all-ips lookups from a table and counts them.
type fakeResolver struct {
	mu    sync.Mutex
	hosts map[string][]netip.Addr
	calls map[string]int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[host]++
	if network != "ip" {
		return nil, fmt.Errorf("network %q, want ip", network)
	}
	addrs, ok := f.hosts[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return addrs, nil
}

func addrs(t *testing.T, ss ...string) []netip.Addr {
	t.Helper()
	var out []netip.Addr
	for _, s := range ss {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func testApp() (a *app, out, errw *bytes.Buffer) {
	out, errw = &bytes.Buffer{}, &bytes.Buffer{}
	a = &app{version: "test", out: out, errw: errw}
	a.o.policy = "default"
	a.o.noControl = true // the tests never reach the internet
	return a, out, errw
}

func TestUsableAddrs(t *testing.T) {
	in := addrs(t, "2001:db8::2", "::ffff:192.0.2.9", "192.0.2.1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "192.0.2.1", "fe80::1%eth0", "2001:db8::1")
	var got []string
	for _, a := range usableAddrs(in) {
		got = append(got, a.String())
	}
	want := "192.0.2.1 192.0.2.9 2001:db8::1 2001:db8::2 fe80::1"
	if strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestExpand(t *testing.T) {
	res := &fakeResolver{hosts: map[string][]netip.Addr{
		"multi.example": addrs(t, "2001:db8::1", "192.0.2.2", "192.0.2.1"),
		"sink.example":  addrs(t, "0.0.0.0", "::"),
	}}
	a, _, _ := testApp()
	var logs bytes.Buffer
	a.log = zerolog.New(&logs)
	a.resolver = res
	a.o.allIPs = true

	in := []input.Target{
		{Host: "multi.example", Port: 443, Service: "tls"},
		{Host: "multi.example", Port: 25, Service: "smtp"},
		{Host: "192.0.2.99", Port: 443, Service: "tls"},
		{Host: "pinned.example", Port: 443, Service: "tls", IP: "198.51.100.1"},
		{Host: "nx.example", Port: 22, Service: "ssh"},
		{Host: "sink.example", Port: 443, Service: "tls"},
	}
	var got []string
	for _, tg := range a.expand(context.Background(), in) {
		got = append(got, tg.String())
	}
	want := []string{
		"multi.example:443:tls ip=192.0.2.1", "multi.example:443:tls ip=192.0.2.2", "multi.example:443:tls ip=2001:db8::1",
		"multi.example:25:smtp ip=192.0.2.1", "multi.example:25:smtp ip=192.0.2.2", "multi.example:25:smtp ip=2001:db8::1",
		"192.0.2.99:443:tls",
		"pinned.example:443:tls ip=198.51.100.1",
		"nx.example:22:ssh",
		"sink.example:443:tls",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if res.calls["multi.example"] != 1 {
		t.Errorf("multi.example was looked up %d times for two ports", res.calls["multi.example"])
	}
	for _, h := range []string{"192.0.2.99", "pinned.example"} {
		if res.calls[h] != 0 {
			t.Errorf("%s needs no lookup, got %d", h, res.calls[h])
		}
	}
	for _, want := range []string{"lookup failed", "nx.example", "no usable address", "sink.example"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	if strings.Contains(logs.String(), "proxy") {
		t.Errorf("a direct scan must not warn about the proxy:\n%s", logs.String())
	}
}

func TestExpandCapsAndWarnsAboutProxyDNS(t *testing.T) {
	var many []string
	for i := 1; i <= 40; i++ {
		many = append(many, fmt.Sprintf("192.0.2.%d", i))
	}
	a, _, _ := testApp()
	var logs bytes.Buffer
	a.log = zerolog.New(&logs)
	a.resolver = &fakeResolver{hosts: map[string][]netip.Addr{"pool.example": addrs(t, many...)}}
	a.o.socks5 = "127.0.0.1:1080"

	got := a.expand(context.Background(), []input.Target{{Host: "pool.example", Port: 443, Service: "tls"}})
	if len(got) != maxIPsPerHost {
		t.Fatalf("%d targets, want the cap of %d", len(got), maxIPsPerHost)
	}
	if got[0].IP != "192.0.2.1" || got[len(got)-1].IP != "192.0.2.32" {
		t.Errorf("the cap must keep the lowest addresses in order: %s .. %s", got[0].IP, got[len(got)-1].IP)
	}
	for _, want := range []string{"more addresses than the limit", "DNS does not go through the proxy"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	if n := strings.Count(logs.String(), "DNS does not go through the proxy"); n != 1 {
		t.Errorf("the proxy warning appeared %d times", n)
	}
}

const nmapXML = `<?xml version="1.0"?>
<nmaprun>
 <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
  <hostnames><hostname name="mail.example.org" type="user"/></hostnames>
  <ports>
   <port protocol="tcp" portid="25"><state state="open"/><service name="smtp"/></port>
   <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
   <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
  </ports></host>
</nmaprun>`

func TestCollectTargets(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# comment\nlisted.example:8443 front.example\nexample.com:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nm := filepath.Join(dir, "scan.xml")
	if err := os.WriteFile(nm, []byte(nmapXML), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, errw := testApp()
	a.o.inputFile, a.o.nmapFile = list, nm
	ts, err := a.collectTargets([]string{"example.com", "db.example.com:5432"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range ts {
		got = append(got, tg.String())
	}
	want := []string{
		"example.com:443:tls",
		"db.example.com:5432:postgres",
		"listed.example:8443:tls sni=front.example",
		"mail.example.org:25:smtp ip=192.0.2.10",
		"mail.example.org:443:tls ip=192.0.2.10",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, want := range []string{"nmap: 1 hosts up, 3 open TCP ports, 2 probeable targets, 1 ports skipped", "skipped mail.example.org:80 (http)"} {
		if !strings.Contains(errw.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, errw.String())
		}
	}
}

func TestCollectTargetsStdinAndErrors(t *testing.T) {
	a, _, _ := testApp()
	a.stdin = strings.NewReader("a.example:443\nb.example:22\n")
	a.o.inputFile = "-"
	ts, err := a.collectTargets(nil)
	if err != nil || len(ts) != 2 || ts[1].Service != input.ServiceSSH {
		t.Fatalf("stdin list: %v %v", ts, err)
	}

	a, _, _ = testApp()
	a.o.inputFile, a.o.nmapFile = "-", "-"
	if _, err := a.collectTargets(nil); err == nil || !strings.Contains(err.Error(), "both read stdin") {
		t.Errorf("two stdin readers: %v", err)
	}

	a, _, _ = testApp()
	if _, err := a.collectTargets(nil); err == nil || !strings.Contains(err.Error(), "no targets") {
		t.Errorf("no targets: %v", err)
	}
	if _, err := a.collectTargets([]string{"bad/host"}); err == nil {
		t.Error("a bad argument was accepted")
	}

	a, _, _ = testApp()
	a.o.helo = "two words"
	if _, err := a.collectTargets([]string{"x.example"}); err == nil || !strings.Contains(err.Error(), "--helo") {
		t.Errorf("bad --helo: %v", err)
	}

	a, _, _ = testApp()
	a.o.inputFile = filepath.Join(t.TempDir(), "missing.txt")
	if _, err := a.collectTargets(nil); err == nil {
		t.Error("a missing file was accepted")
	}

	a, _, _ = testApp()
	a.stdin = strings.NewReader("ok.example\nbad/host\n")
	a.o.inputFile = "-"
	if _, err := a.collectTargets(nil); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a bad line must name itself and fail the scan: %v", err)
	}
}

func TestNmapSkippedListIsCappedUnlessVerbose(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<nmaprun><host><status state="up"/><address addr="192.0.2.20" addrtype="ipv4"/><ports>`)
	for p := 1; p <= 12; p++ {
		fmt.Fprintf(&b, `<port protocol="tcp" portid="%d"><state state="open"/><service name="gopher"/></port>`, 7000+p)
	}
	b.WriteString(`</ports></host></nmaprun>`)
	path := filepath.Join(t.TempDir(), "scan.xml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, verbose := range []bool{false, true} {
		a, _, errw := testApp()
		a.o.nmapFile, a.o.verbose = path, verbose
		_, err := a.collectTargets(nil)
		if err == nil || !strings.Contains(err.Error(), "no targets") {
			t.Fatalf("a file with nothing probeable is not a scan: %v", err)
		}
		n := strings.Count(errw.String(), "skipped 192.0.2.20:")
		switch {
		case verbose && n != 12:
			t.Errorf("-v lists %d of 12 skipped ports", n)
		case !verbose && n != maxSkippedShown:
			t.Errorf("without -v %d skipped ports are listed, want %d", n, maxSkippedShown)
		}
		more := strings.Contains(errw.String(), "2 more skipped, -v lists them")
		if more == verbose {
			t.Errorf("verbose=%v: the 'more skipped' hint is %v\n%s", verbose, more, errw.String())
		}
	}
}

func TestTLSTargets(t *testing.T) {
	cases := []struct {
		name     string
		starttls string
		args     []string
		want     []string
	}{
		{"plain default port", "", []string{"example.com"}, []string{"example.com:443:tls"}},
		{"plain explicit port", "", []string{"example.com:8443"}, []string{"example.com:8443:tls"}},
		{"smtp default port", "smtp", []string{"mx.example.org"}, []string{"mx.example.org:25:smtp"}},
		{"imap default port", "IMAP", []string{"mx.example.org"}, []string{"mx.example.org:143:imap"}},
		{"postgresql alias", "postgresql", []string{"db.example.org"}, []string{"db.example.org:5432:postgres"}},
		{"explicit port wins", "smtp", []string{"mx.example.org:2525", "[2001:db8::1]"}, []string{"mx.example.org:2525:smtp", "2001:db8::1:25:smtp"}},
	}
	for _, c := range cases {
		a, _, _ := testApp()
		a.o.starttls = c.starttls
		ts, err := a.tlsTargets(c.args)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got []string
		for _, tg := range ts {
			got = append(got, fmt.Sprintf("%s:%d:%s", tg.Host, tg.Port, tg.Service))
		}
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	a, _, _ := testApp()
	a.o.starttls = "gopher"
	if _, err := a.tlsTargets([]string{"x"}); err == nil || !strings.Contains(err.Error(), "--starttls") {
		t.Errorf("unknown protocol: %v", err)
	}
	a, _, _ = testApp()
	a.o.helo = "bad name"
	if _, err := a.tlsTargets([]string{"x"}); err == nil || !strings.Contains(err.Error(), "--helo") {
		t.Errorf("bad helo: %v", err)
	}
}

func TestTimeoutFor(t *testing.T) {
	a, _, _ := testApp()
	if got := a.timeoutFor(false); got != defaultTimeout {
		t.Errorf("unset, plain: %s", got)
	}
	if got := a.timeoutFor(true); got != startTLSTimeout {
		t.Errorf("unset, STARTTLS: %s", got)
	}
	a.o.timeout, a.o.timeoutSet = 3*time.Second, true
	if a.timeoutFor(true) != 3*time.Second || a.timeoutFor(false) != 3*time.Second {
		t.Errorf("--timeout must win everywhere: %s %s", a.timeoutFor(true), a.timeoutFor(false))
	}
}

// The timeout counts as set only when the user passed the flag, however the
// value compares with the default.
func TestTimeoutSetFollowsTheFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"explain"}, false},
		{[]string{"--timeout", "8s", "explain"}, true},
		{[]string{"--timeout=2s", "explain"}, true},
	} {
		a, out, _ := testApp()
		a.out = out
		root := a.rootCmd()
		root.SilenceUsage, root.SilenceErrors = true, true
		root.SetArgs(c.args)
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		if a.o.timeoutSet != c.want {
			t.Errorf("%v: timeoutSet = %v", c.args, a.o.timeoutSet)
		}
	}
}

func TestForEach(t *testing.T) {
	var calls [50]atomic.Int32
	var inFlight, peak atomic.Int32
	forEach(context.Background(), len(calls), 4, func(i int) {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(3 * time.Millisecond)
		calls[i].Add(1)
		inFlight.Add(-1)
	})
	for i := range calls {
		if calls[i].Load() != 1 {
			t.Fatalf("index %d ran %d times", i, calls[i].Load())
		}
	}
	if peak.Load() < 2 || peak.Load() > 4 {
		t.Errorf("peak concurrency %d with 4 workers", peak.Load())
	}

	var serial atomic.Int32
	forEach(context.Background(), 10, 0, func(int) {
		if serial.Add(1) != 1 {
			t.Error("fewer than one worker means one, not several")
		}
		time.Sleep(time.Millisecond)
		serial.Add(-1)
	})

	forEach(context.Background(), 0, 4, func(int) { t.Error("called with nothing to do") })
}

func TestForEachStopsHandingOutWorkWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var ran atomic.Int32
	forEach(ctx, 100, 1, func(int) {
		ran.Add(1)
		cancel()
	})
	if ran.Load() != 1 {
		t.Errorf("%d calls after the first one cancelled the scan", ran.Load())
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	forEach(cancelled, 10, 4, func(int) { t.Error("started after cancellation") })
}

// smtpServer is a mail server that offers STARTTLS and then serves cfg.
func smtpServer(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		l.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				_, _ = io.WriteString(c, "220 mx.example ESMTP\r\n")
				if l, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(l, "EHLO ") {
					return
				}
				_, _ = io.WriteString(c, "250-mx.example\r\n250 STARTTLS\r\n")
				if l, err := br.ReadString('\n'); err != nil || strings.TrimSpace(l) != "STARTTLS" {
					return
				}
				_, _ = io.WriteString(c, "220 go ahead\r\n")
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func decodeReports(t *testing.T, out string) []*check.Report {
	t.Helper()
	var doc Document
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	return doc.Reports
}

func TestRunKeepsInputOrderAcrossServicesAndWorkers(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(web.Close)
	webPort := web.Listener.Addr().(*net.TCPAddr).Port
	smtpPort := smtpServer(t, &tls.Config{Certificates: web.TLS.Certificates})
	dead := closedPort(t)

	ts := []input.Target{
		{Host: "127.0.0.1", Port: dead, Service: input.ServiceSSH},
		{Host: "127.0.0.1", Port: smtpPort, Service: "smtp"},
		{Host: "127.0.0.1", Port: webPort, Service: input.ServiceTLS},
		{Host: "127.0.0.1", Port: dead, Service: "smtp"},
	}
	type row struct{ service, target, starttls string }
	var first []row
	for _, workers := range []int{1, 4} {
		a, out, _ := testApp()
		a.o.json, a.o.timeout, a.o.concurrency = true, 5*time.Second, workers
		if err := a.run(context.Background(), ts); err != nil {
			t.Fatal(err)
		}
		reps := decodeReports(t, out.String())
		if len(reps) != len(ts) {
			t.Fatalf("workers=%d: %d reports for %d targets", workers, len(reps), len(ts))
		}
		var rows []row
		for _, r := range reps {
			rows = append(rows, row{r.Service, r.Target, r.StartTLS})
		}
		want := []row{
			{"ssh", "127.0.0.1:" + strconv.Itoa(dead), ""},
			{"tls", "127.0.0.1:" + strconv.Itoa(smtpPort), "smtp"},
			{"tls", "127.0.0.1:" + strconv.Itoa(webPort), ""},
			{"tls", "127.0.0.1:" + strconv.Itoa(dead), "smtp"},
		}
		if fmt.Sprint(rows) != fmt.Sprint(want) {
			t.Errorf("workers=%d: reports are not in input order:\n got %v\nwant %v", workers, rows, want)
		}
		if first == nil {
			first = rows
		} else if fmt.Sprint(first) != fmt.Sprint(rows) {
			t.Errorf("the order depends on the worker count:\n%v\n%v", first, rows)
		}
		if reps[0].Posture != check.PostureUnknown || reps[3].Posture != check.PostureUnknown {
			t.Errorf("a dead port is unknown, got %s and %s", reps[0].Posture, reps[3].Posture)
		}
		if reps[1].Posture != check.PosturePQ || reps[2].Posture != check.PosturePQ {
			t.Errorf("both live servers offer X25519MLKEM768: %s (smtp) %s (tls)", reps[1].Posture, reps[2].Posture)
		}
		if res := reps[1].Find("TLS-STARTTLS"); res == nil || res.Status != check.Pass {
			t.Errorf("the smtp report lacks a passing TLS-STARTTLS: %+v", res)
		}
		if reps[2].Find("TLS-STARTTLS") != nil {
			t.Error("a TLS-from-the-first-byte target has no STARTTLS result")
		}
	}
}

func TestRunWithAllIPsProbesEveryAddress(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(web.Close)
	port := web.Listener.Addr().(*net.TCPAddr).Port

	a, out, _ := testApp()
	a.o.json, a.o.timeout, a.o.allIPs = true, 5*time.Second, true
	// The test server binds 127.0.0.1 only, so nothing listens on ::1.
	a.resolver = &fakeResolver{hosts: map[string][]netip.Addr{"site.example": addrs(t, "::1", "127.0.0.1")}}
	if err := a.run(context.Background(), []input.Target{{Host: "site.example", Port: port, Service: input.ServiceTLS}}); err != nil {
		t.Fatal(err)
	}
	reps := decodeReports(t, out.String())
	if len(reps) != 2 {
		t.Fatalf("%d reports for a name with two addresses", len(reps))
	}
	if reps[0].IP != "127.0.0.1" || reps[1].IP != "::1" {
		t.Errorf("IPv4 must come first: %q then %q", reps[0].IP, reps[1].IP)
	}
	for _, r := range reps {
		if r.Target != "site.example:"+strconv.Itoa(port) {
			t.Errorf("the report is named %q, want the name that was asked for", r.Target)
		}
	}
	if reps[0].Posture != check.PosturePQ {
		t.Errorf("the address with a server: %s", reps[0].Posture)
	}
	if reps[1].Posture != check.PostureUnknown {
		t.Errorf("the address with no server must be unknown, not a finding: %s", reps[1].Posture)
	}
}

func TestRunAfterCancellationProducesNoReports(t *testing.T) {
	a, out, _ := testApp()
	a.o.json = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := a.run(ctx, []input.Target{{Host: "127.0.0.1", Port: closedPort(t), Service: input.ServiceTLS}})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.reports) != 0 {
		t.Errorf("%d reports from a cancelled scan", len(a.reports))
	}
	if reps := decodeReports(t, out.String()); len(reps) != 0 {
		t.Errorf("%d reports in the output", len(reps))
	}
}

func TestScanAndTLSCommandErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"scan without targets", []string{"scan"}, "no targets"},
		{"two stdin readers", []string{"scan", "-i", "-", "--nmap", "-"}, "both read stdin"},
		{"bad scan target", []string{"scan", "bad/host"}, "bad/host"},
		{"bad helo", []string{"scan", "--helo", "two words", "x.example"}, "--helo"},
		{"unknown starttls", []string{"tls", "--starttls", "gopher", "x.example"}, "--starttls"},
		{"tls needs a target", []string{"tls"}, "arg"},
	}
	for _, c := range cases {
		a, out, errw := testApp()
		a.out = out
		a.errw = errw
		root := a.rootCmd()
		root.SilenceUsage, root.SilenceErrors = true, true
		root.SetArgs(append(c.args, "--no-control"))
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to mention %q", c.name, err, c.want)
		}
	}
}

func TestHelpMentionsTheNewInputs(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"scan", []string{"--nmap", "--input", "--all-ips", "--helo", "smtp|imap|pop3|ftp|postgres"}},
		{"tls", []string{"--starttls", "--helo", "--all-ips", "smtp|imap|pop3|ftp|postgres"}},
		{"ssh", []string{"--all-ips"}},
	} {
		a, out, _ := testApp()
		a.out = out
		root := a.rootCmd()
		var help bytes.Buffer
		root.SetOut(&help)
		root.SetErr(&help)
		root.SetArgs([]string{c.cmd, "--help"})
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(help.String(), w) {
				t.Errorf("%s --help lacks %q:\n%s", c.cmd, w, help.String())
			}
		}
	}
}
