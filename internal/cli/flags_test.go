package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/csv"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/input"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

const noControl = "--no-control" // the tests never reach the internet

// runApp runs a command line against a fresh app, as the process would, and
// returns what it printed, what it wrote to stderr, the app (for its reports)
// and the error of the command.
func runApp(t *testing.T, args ...string) (stdout, stderr string, a *app, err error) {
	t.Helper()
	a, out, errw := testApp()
	root := a.rootCmd()
	root.SilenceUsage, root.SilenceErrors = true, true
	root.SetArgs(args)
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err = root.Execute()
	return out.String(), errw.String(), a, err
}

func testCerts(t *testing.T) []tls.Certificate {
	t.Helper()
	web := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(web.Close)
	return web.TLS.Certificates
}

func addr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// closedPorts returns n distinct ports that nothing listens on.
func closedPorts(t *testing.T, n int) []int {
	t.Helper()
	var ls []net.Listener
	var ports []int
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range ls {
		l.Close()
	}
	return ports
}

// gauge counts connections that are waiting to be served, and the most there
// were at once.
type gauge struct{ cur, peak atomic.Int32 }

func (g *gauge) enter() {
	n := g.cur.Add(1)
	for {
		p := g.peak.Load()
		if n <= p || g.peak.CompareAndSwap(p, n) {
			return
		}
	}
}

func (g *gauge) leave() { g.cur.Add(-1) }

// slowServer is a TLS server that makes every client wait hold before it
// answers. g sees how many clients wait at once. A client that opens one
// connection at a time never waits on two, because the next connection only
// starts once the server has answered the last.
func slowServer(t *testing.T, certs []tls.Certificate, g *gauge, hold time.Duration) int {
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
	cfg := &tls.Config{Certificates: certs}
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
				g.enter()
				time.Sleep(hold)
				g.leave()
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// dropServer closes every connection at once and counts them.
func dropServer(t *testing.T, n *atomic.Int32) int {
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
			n.Add(1)
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestEveryFormatThroughTheCLI(t *testing.T) {
	port := smtpServer(t, &tls.Config{Certificates: testCerts(t)})
	target := addr(port)
	base := []string{"tls", "--starttls", "smtp", "--profile", "quick", "--score", "--timeout", "5s", noControl}

	for _, format := range []string{"text", "json", "jsonl", "csv", "html"} {
		out, errOut, a, err := runApp(t, append(append([]string{}, base...), "--format", format, target)...)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if errOut != "" {
			t.Errorf("%s: unexpected stderr %q", format, errOut)
		}
		if len(a.reports) != 1 {
			t.Fatalf("%s: %d reports", format, len(a.reports))
		}
		rep := a.reports[0]
		if rep.Score == nil || rep.StartTLS != "smtp" || rep.Posture != check.PosturePQ {
			t.Errorf("%s: score %v, starttls %q, posture %s", format, rep.Score, rep.StartTLS, rep.Posture)
		}
		switch format {
		case "text":
			for _, want := range []string{"== tls  " + target, "starttls=smtp", "  score: ", "summary: 1 pq"} {
				if !strings.Contains(out, want) {
					t.Errorf("text lacks %q:\n%s", want, out)
				}
			}
		case "json":
			reps := decodeReports(t, out)
			if len(reps) != 1 || reps[0].Score == nil || reps[0].Find("TLS-STARTTLS") == nil {
				t.Errorf("json: %+v", reps)
			}
		case "jsonl":
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) != 1 || !strings.Contains(lines[0], `"tool":"pqprobe"`) || !strings.Contains(lines[0], `"score":`) {
				t.Errorf("jsonl: %q", out)
			}
		case "csv":
			rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
			if err != nil || len(rows) != 1+len(rep.Results) {
				t.Fatalf("csv: %d rows for %d results: %v", len(rows), len(rep.Results), err)
			}
			col := map[string]int{}
			for i, h := range rows[0] {
				col[h] = i
			}
			if rows[1][col["target"]] != target || rows[1][col["score"]] != strconv.Itoa(rep.Score.Total) || rows[1][col["starttls"]] != "smtp" {
				t.Errorf("csv row: %q", rows[1])
			}
		case "html":
			p := parsePage(t, out)
			if p.articles != 1 || p.meters < 2 || !strings.Contains(p.text, "Grade "+rep.Score.Grade) {
				t.Errorf("html: %d sections, %d meters, grade %q missing from the text", p.articles, p.meters, rep.Score.Grade)
			}
		}
	}
}

func TestOutputFlagWritesTheReportToAFile(t *testing.T) {
	port := smtpServer(t, &tls.Config{Certificates: testCerts(t)})
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.json")
	if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, _, err := runApp(t, "tls", "--starttls", "smtp", "--profile", "quick", "--timeout", "5s", noControl,
		"-o", path, "--format", "json", addr(port))
	if err != nil {
		t.Fatal(err)
	}
	if out != "" {
		t.Errorf("stdout is %q, want nothing when -o is given", out)
	}
	if want := "wrote 1 report to " + path + "\n"; !strings.Contains(errOut, want) {
		t.Errorf("stderr %q lacks %q", errOut, want)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if reps := decodeReports(t, string(b)); len(reps) != 1 {
		t.Errorf("%d reports in the file", len(reps))
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("the report is world-readable: %v %v", st.Mode(), err)
		}
	}

	// --json is --format json, and two reports are "reports".
	dead := closedPorts(t, 2)
	path = filepath.Join(dir, "two.json")
	_, errOut, _, err = runApp(t, "scan", noControl, "--timeout", "2s", "--retries", "0", "--json", "-o", path, addr(dead[0]), addr(dead[1]))
	if err != nil {
		t.Fatal(err)
	}
	if want := "wrote 2 reports to " + path + "\n"; !strings.Contains(errOut, want) {
		t.Errorf("stderr %q lacks %q", errOut, want)
	}
	if b, err := os.ReadFile(path); err != nil || len(decodeReports(t, string(b))) != 2 {
		t.Errorf("the file: %v %q", err, b)
	}
}

func TestBadFlagsFailBeforeAnythingIsProbed(t *testing.T) {
	dir := t.TempDir()
	target := addr(closedPorts(t, 1)[0])
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown format", []string{"tls", "--format", "xml", target, noControl}, "--format"},
		{"json and another format", []string{"tls", "--json", "--format", "csv", target, noControl}, "conflicts"},
		{"unknown profile", []string{"tls", "--profile", "fast", target, noControl}, "--profile"},
		{"unknown require", []string{"tls", "--require", "maybe", target, noControl}, "--require"},
		{"zero concurrency", []string{"scan", "--concurrency", "0", target, noControl}, "--concurrency"},
		{"negative concurrency", []string{"scan", "--concurrency", "-3", target, noControl}, "--concurrency"},
		{"negative per-target", []string{"tls", "--per-target", "-1", target, noControl}, "--per-target"},
		{"negative retries", []string{"tls", "--retries", "-1", target, noControl}, "--retries"},
		{"output is a directory", []string{"tls", "-o", dir, target, noControl}, "directory"},
		{"output in a missing directory", []string{"tls", "-o", filepath.Join(dir, "no", "r.json"), target, noControl}, "--output"},
		{"format on explain", []string{"explain", "--format", "xml"}, "--format"},
		{"output on wg", []string{"wg", "conf", "x.conf", "-o", dir}, "directory"},
		{"ssh refuses a TLS-only --require", []string{"ssh", "--require", "hybrid", target}, "applies to TLS targets"},
		{"ssh has no --score", []string{"ssh", "--score", target}, "unknown flag"},
		{"ssh has no --per-target", []string{"ssh", "--per-target", "2", target}, "unknown flag"},
		{"ssh profile", []string{"ssh", "--profile", "fast", target}, "--profile"},
	} {
		_, _, a, err := runApp(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to mention %q", c.name, err, c.want)
		}
		if len(a.reports) != 0 {
			t.Errorf("%s: %d targets were probed before the flag was rejected", c.name, len(a.reports))
		}
	}
}

func TestRequireGateSetsTheExitCode(t *testing.T) {
	port := smtpServer(t, &tls.Config{Certificates: testCerts(t)})
	dead := closedPorts(t, 1)[0]
	cmd := func(target string, extra ...string) []string {
		args := []string{"tls", "--starttls", "smtp", "--profile", "quick", "--timeout", "5s", "--retries", "0", noControl}
		return append(append(args, extra...), target)
	}
	for _, c := range []struct {
		name   string
		args   []string
		code   int
		status check.Status // of TLS-REQUIRE; empty when the report must not have one
	}{
		{"hybrid met by a hybrid server", cmd(addr(port), "--require", "hybrid"), ExitOK, check.Pass},
		{"pq-only not met by a server that still serves classical clients", cmd(addr(port), "--require", "pq-only"), ExitThreshold, check.Fail},
		{"hybrid on a dead port cannot be decided", cmd(addr(dead), "--require", "hybrid"), ExitUnknown, check.Unknown},
		{"no gate, no verdict", cmd(addr(port)), ExitOK, ""},
		{"no gate, a dead port is not an error", cmd(addr(dead)), ExitOK, ""},
		{"--fail-on alone still makes a dead port 3", cmd(addr(dead), "--fail-on", "classical"), ExitUnknown, ""},
	} {
		_, _, a, err := runApp(t, c.args...)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := exitFor(a.reports, a.o.failOn); got != c.code {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.code)
		}
		res := a.reports[0].Find("TLS-REQUIRE")
		switch {
		case c.status == "" && res != nil:
			t.Errorf("%s: a TLS-REQUIRE result without --require", c.name)
		case c.status != "" && (res == nil || res.Status != c.status):
			t.Errorf("%s: TLS-REQUIRE %+v, want status %s", c.name, res, c.status)
		}
	}
}

func TestProfileFlagSelectsTheProbeSet(t *testing.T) {
	port := smtpServer(t, &tls.Config{Certificates: testCerts(t)})
	scan := func(profile string) *check.Report {
		out, _, _, err := runApp(t, "tls", "--starttls", "smtp", "--profile", profile, "--timeout", "5s", noControl, "--format", "json", addr(port))
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		reps := decodeReports(t, out)
		if len(reps) != 1 {
			t.Fatalf("%s: %d reports", profile, len(reps))
		}
		return reps[0]
	}
	hasNote := func(r *check.Report, prefix string) bool {
		for _, n := range r.Notes {
			if strings.HasPrefix(n, prefix) {
				return true
			}
		}
		return false
	}
	quick, standard := scan("quick"), scan("standard")
	if !hasNote(quick, "profile quick") || hasNote(standard, "profile quick") {
		t.Errorf("notes: quick %q, standard %q", quick.Notes, standard.Notes)
	}
	if len(quick.Results) >= len(standard.Results) {
		t.Errorf("quick reports %d results, standard %d: quick must probe less", len(quick.Results), len(standard.Results))
	}
	if quick.Posture != standard.Posture {
		t.Errorf("the profile changed the verdict on a clear-cut server: %s vs %s", quick.Posture, standard.Posture)
	}
}

func TestRetriesFlagCountsTheAttempts(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want int
	}{
		{"no retries", []string{"--retries", "0"}, 3},
		{"the default is one retry", nil, 6},
		{"two retries", []string{"--retries", "2"}, 9},
	} {
		var n atomic.Int32
		port := dropServer(t, &n)
		args := append([]string{"tls", "--profile", "quick", "--timeout", "5s", noControl}, c.args...)
		_, _, a, err := runApp(t, append(args, addr(port))...)
		if err != nil {
			t.Fatal(err)
		}
		// Three first-wave handshakes, each attempted once plus the retries.
		if got := int(n.Load()); got != c.want {
			t.Errorf("%s: %d connections, want %d", c.name, got, c.want)
		}
		if a.reports[0].Posture != check.PostureUnknown {
			t.Errorf("%s: a server that hangs up is unknown, got %s", c.name, a.reports[0].Posture)
		}
	}
}

func TestPerTargetAndConcurrencyFlagsBoundTheConnections(t *testing.T) {
	certs := testCerts(t)
	scan := func(perTarget, concurrency string) int32 {
		var g gauge
		args := []string{"scan", "--profile", "quick", "--timeout", "5s", "--per-target", perTarget, "--concurrency", concurrency, noControl}
		for i := 0; i < 3; i++ {
			args = append(args, addr(slowServer(t, certs, &g, 100*time.Millisecond)))
		}
		_, _, a, err := runApp(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		if len(a.reports) != 3 {
			t.Fatalf("%d reports for three targets", len(a.reports))
		}
		return g.peak.Load()
	}
	if p := scan("1", "1"); p != 1 {
		t.Errorf("--per-target 1 --concurrency 1: %d connections waited at once, want exactly one", p)
	}
	if p := scan("1", "3"); p < 2 {
		t.Errorf("--concurrency 3: %d connections waited at once, want targets probed in parallel", p)
	}
	if p := scan("8", "1"); p < 2 {
		t.Errorf("--per-target 8: %d connections waited at once, want the handshakes of one target in parallel", p)
	}
}

func TestOptionsFollowTheFlags(t *testing.T) {
	a, _, _ := testApp()
	a.o.profile, a.o.perTarget, a.o.retries, a.o.require, a.o.score = "thorough", 3, 2, "pq-only", true
	a.o.sni, a.o.helo = "front.example", "scanner.example"
	o := a.tlsOptions(nil, input.Target{Host: "mx.example", Port: 25, Service: "smtp"})
	if o.Profile != tlsprobe.ProfileThorough || o.PerTarget != 3 || o.Retries != 2 || o.Require != tlsprobe.RequirePQOnly || !o.Score {
		t.Errorf("probe flags did not reach the options: %+v", o)
	}
	if o.SNI != "front.example" || o.Helo != "scanner.example" || string(o.StartTLS) != "smtp" || o.Timeout != startTLSTimeout {
		t.Errorf("target flags did not reach the options: %+v", o)
	}
	own := a.tlsOptions(nil, input.Target{Host: "h.example", Port: 443, Service: input.ServiceTLS, SNI: "own.example", IP: "192.0.2.7"})
	if own.SNI != "own.example" || own.IP != "192.0.2.7" || own.StartTLS != "" || own.Timeout != defaultTimeout {
		t.Errorf("a target's own SNI wins over --sni: %+v", own)
	}

	b, _, _ := testApp()
	plain := b.tlsOptions(nil, input.Target{Host: "h.example", Port: 443, Service: input.ServiceTLS})
	if plain.Profile != tlsprobe.ProfileStandard || plain.Require != "" || plain.Score || plain.PerTarget != 0 {
		t.Errorf("defaults: %+v", plain)
	}

	for profile, confirm := range map[string]bool{"quick": false, "standard": true, "thorough": true, "": true} {
		s, _, _ := testApp()
		s.o.profile, s.o.retries = profile, 2
		so := s.sshOptions(nil, input.Target{Host: "h.example", Port: 22, IP: "192.0.2.1", Service: input.ServiceSSH})
		if so.Confirm != confirm || so.Retries != 2 || so.IP != "192.0.2.1" || so.Host != "h.example" || so.Port != 22 {
			t.Errorf("ssh profile %q: %+v", profile, so)
		}
	}
}

func TestHelpListsTheProbeFlags(t *testing.T) {
	all := []string{"--profile", "--concurrency", "--retries", "--format", "--output", "--require"}
	tlsOnly := []string{"--per-target", "--score"}
	for _, c := range []struct {
		cmd    string
		want   []string
		absent []string
	}{
		{"tls", append(append([]string{}, all...), tlsOnly...), nil},
		{"scan", append(append([]string{}, all...), tlsOnly...), nil},
		{"ssh", all, tlsOnly},
	} {
		a, _, _ := testApp()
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
		for _, w := range c.absent {
			if strings.Contains(help.String(), w) {
				t.Errorf("%s --help lists %q, which does nothing there", c.cmd, w)
			}
		}
	}

	a, _, _ := testApp()
	root := a.rootCmd()
	var help bytes.Buffer
	root.SetOut(&help)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"was not met", "could not be decided", "text|json|jsonl|csv|html"} {
		if !strings.Contains(help.String(), w) {
			t.Errorf("--help lacks %q:\n%s", w, help.String())
		}
	}
}

func TestInterruptedScanSaysHowMuchWasProbed(t *testing.T) {
	a, _, errw := testApp()
	a.o.json = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.run(ctx, []input.Target{{Host: "127.0.0.1", Port: closedPorts(t, 1)[0], Service: input.ServiceTLS}}); err != nil {
		t.Fatal(err)
	}
	if want := "interrupted after probing 0 of 1 target; the report is partial"; !strings.Contains(errw.String(), want) {
		t.Errorf("stderr %q lacks %q", errw.String(), want)
	}

	b, _, errw := testApp()
	b.o.json, b.o.timeout, b.o.retries = true, 2*time.Second, 0
	ts := []input.Target{{Host: "127.0.0.1", Port: closedPorts(t, 1)[0], Service: input.ServiceTLS}}
	if err := b.run(context.Background(), ts); err != nil {
		t.Fatal(err)
	}
	if errw.Len() != 0 {
		t.Errorf("a complete scan writes nothing to stderr, got %q", errw.String())
	}
}
