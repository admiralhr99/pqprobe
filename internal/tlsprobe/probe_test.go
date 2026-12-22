package tlsprobe

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// countingListener counts accepted connections.
type countingListener struct {
	net.Listener
	n atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

func startCounting(t *testing.T, cfg *tls.Config) (int, *countingListener) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	cl := &countingListener{Listener: srv.Listener}
	srv.Listener = cl
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port, cl
}

func probeOpts(port int, mutate func(*Options)) Options {
	o := Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}}
	if mutate != nil {
		mutate(&o)
	}
	return o
}

func absent(t *testing.T, r *check.Report, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if res := r.Find(id); res != nil {
			t.Errorf("%s should not be in this profile, got %s: %s", id, res.Status, res.Detail)
		}
	}
}

func present(t *testing.T, r *check.Report, want map[string]check.Status) {
	t.Helper()
	for id, st := range want {
		res := r.Find(id)
		if res == nil {
			t.Errorf("%s missing", id)
			continue
		}
		if res.Status != st {
			t.Errorf("%s = %s (%s), want %s", id, res.Status, res.Detail, st)
		}
		if res.Status == check.Unknown && res.Evidence != "" {
			t.Errorf("%s: unknown carries evidence %q", id, res.Evidence)
		}
	}
}

func TestProbeStandardProfileOnHybridServer(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Require = RequireHybrid }))
	if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred || r.Fallback != check.FallbackAccepted {
		t.Fatalf("posture %s mode %s fallback %s", r.Posture, r.Mode, r.Fallback)
	}
	present(t, r, map[string]check.Status{
		"TLS-KEX-X25519MLKEM768": check.Pass, "TLS-KEX-SECP256R1MLKEM768": check.Pass, "TLS-KEX-SECP384R1MLKEM1024": check.Pass,
		"TLS-MODE": check.Info, "TLS-GROUP-PREF": check.Pass, "TLS-HRR": check.Pass,
		"TLS-PURE-MLKEM768": check.Info, "TLS-10-ACCEPTED": check.Pass, "TLS-11-ACCEPTED": check.Pass,
		"TLS-CERT-CHAIN": check.Info, "TLS-CERT-LIFETIME": check.Info, "TLS-REQUIRE": check.Pass,
	})
	absent(t, r, "TLS-HRR-FORCED", "TLS-MLDSA", "TLS-LARGE-CH", "TLS-SPLIT-CH", "TLS-SSL3-ACCEPTED", "TLS-PURE-MLKEM1024",
		"TLS-PURE-MLKEM512", "TLS-KEX-KYBER-DRAFT")
	if r.Score != nil {
		t.Error("the score is opt-in")
	}
}

func TestProbeThoroughProfileAddsTheDeepProbes(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Profile = ProfileThorough }))
	present(t, r, map[string]check.Status{
		"TLS-HRR-FORCED": check.Pass, "TLS-MLDSA": check.Info, "TLS-LARGE-CH": check.Pass, "TLS-SPLIT-CH": check.Pass,
		"TLS-SSL3-ACCEPTED": check.Pass, "TLS-PURE-MLKEM1024": check.Info, "TLS-PURE-MLKEM768": check.Info,
		"TLS-PURE-MLKEM512": check.Info, "TLS-KEX-KYBER-DRAFT": check.Info,
	})
	if res := r.Find("TLS-LARGE-CH"); res != nil && !strings.Contains(res.Detail, "1900") {
		t.Errorf("padded size missing from %q", res.Detail)
	}
}

func TestProbeQuickProfileIsCheap(t *testing.T) {
	port, cl := startCounting(t, &tls.Config{})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Profile = ProfileQuick }))
	if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred {
		t.Fatalf("posture %s mode %s", r.Posture, r.Mode)
	}
	if n := cl.n.Load(); n != 3 {
		t.Errorf("quick profile used %d connections, want 3 (control, default client, TLS 1.2)", n)
	}
	present(t, r, map[string]check.Status{"TLS-KEX-X25519MLKEM768": check.Pass, "TLS-NSA-LIST": check.Unknown})
	absent(t, r, "TLS-KEX-SECP256R1MLKEM768", "TLS-KEX-SECP384R1MLKEM1024", "TLS-12-RSA-KEX", "TLS-PURE-MLKEM768",
		"TLS-GROUP-PREF", "TLS-HRR", "TLS-10-ACCEPTED", "TLS-11-ACCEPTED")
	if !strings.Contains(strings.Join(r.Notes, "\n"), "profile quick") {
		t.Errorf("a quick run must say what it skipped: %v", r.Notes)
	}
	if res := r.Find("TLS-NSA-LIST"); res != nil && !strings.Contains(res.Detail, "not probed") {
		t.Errorf("NSA list detail: %q", res.Detail)
	}
}

func TestProbeStandardUsesMoreConnectionsThanQuick(t *testing.T) {
	port, cl := startCounting(t, &tls.Config{})
	Probe(context.Background(), probeOpts(port, nil))
	if n := cl.n.Load(); n <= 3 {
		t.Errorf("standard profile used only %d connections", n)
	}
}

func TestProbeHybridRequiredServer(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	for _, req := range []string{RequireHybrid, RequirePQOnly} {
		r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Require = req }))
		if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridRequired || r.Fallback != check.FallbackRefused {
			t.Fatalf("--require %s: posture %s mode %s fallback %s", req, r.Posture, r.Mode, r.Fallback)
		}
		present(t, r, map[string]check.Status{"TLS-KEX-X25519MLKEM768": check.Pass, "TLS-REQUIRE": check.Pass})
	}
}

func TestProbeClassicalOnlyServerModeAndRequire(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	for _, req := range []string{RequireHybrid, RequirePQOnly} {
		r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Require = req }))
		if r.Posture != check.PostureClassical || r.Mode != check.ModeClassicalOnly {
			t.Fatalf("--require %s: posture %s mode %s", req, r.Posture, r.Mode)
		}
		present(t, r, map[string]check.Status{"TLS-REQUIRE": check.Fail})
	}
}

func TestProbeTLS12OnlyServerStillRatesTheChain(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Profile = ProfileThorough; o.Score = true }))
	if r.Posture != check.PostureClassical || r.Mode != check.ModeClassicalOnly {
		t.Fatalf("posture %s mode %s", r.Posture, r.Mode)
	}
	present(t, r, map[string]check.Status{
		"TLS-13": check.Fail, "TLS-PURE-MLKEM768": check.Info, "TLS-PURE-MLKEM1024": check.Info,
		"TLS-MLDSA": check.Info, "TLS-CERT-CHAIN": check.Info,
	})
	if r.Score == nil || r.Score.Total >= 20 {
		t.Errorf("a TLS 1.2-only classical server must score low, got %+v", r.Score)
	}
}

// The TLS 1.2 probe must rank groups the way a modern client does. crypto/tls
// ignores the order of Config.CurvePreferences, so this rests on the godebug
// line in go.mod (from Go 1.27.5 the default ranks P-384 and P-521 first).
func TestProbeTLS12OffersTheModernGroupOrder(t *testing.T) {
	var mu sync.Mutex
	var offered [][]tls.CurveID
	port, _ := startCounting(t, &tls.Config{MaxVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		ecdhe := slices.ContainsFunc(h.CipherSuites, func(id uint16) bool { return strings.Contains(tls.CipherSuiteName(id), "_ECDHE_") })
		if ecdhe && slices.Contains(h.SupportedVersions, tls.VersionTLS12) && !slices.Contains(h.SupportedVersions, tls.VersionTLS13) {
			mu.Lock()
			offered = append(offered, slices.Clone(h.SupportedCurves))
			mu.Unlock()
		}
		return nil, nil
	}})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Score = true }))
	mu.Lock()
	defer mu.Unlock()
	if len(offered) == 0 {
		t.Fatal("no TLS 1.2 ECDHE ClientHello reached the server")
	}
	want := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	p384Only := 0
	for _, got := range offered {
		if slices.Equal(got, []tls.CurveID{tls.CurveP384}) {
			p384Only++ // TLS-P384's own probe offers only P-384 on purpose
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("TLS 1.2 ClientHello offers %v, want the modern order %v", got, want)
		}
	}
	if p384Only != 1 || len(offered) < 2 {
		t.Errorf("%d P-384-only hellos among %d, want exactly one next to the default ones", p384Only, len(offered))
	}
	if r.Score == nil {
		t.Fatal("no score")
	}
}

func TestProbeAcceptsLegacyVersions(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{MinVersion: tls.VersionTLS10})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Profile = ProfileThorough }))
	present(t, r, map[string]check.Status{
		"TLS-10-ACCEPTED": check.Warn, "TLS-11-ACCEPTED": check.Warn, "TLS-SSL3-ACCEPTED": check.Pass,
	})
	for _, id := range []string{"TLS-10-ACCEPTED", "TLS-11-ACCEPTED"} {
		if res := r.Find(id); res != nil && res.Fix == "" {
			t.Errorf("%s needs a fix", id)
		}
	}
}

func TestProbeEarlyExitSpendsThreeConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close() // not a TLS server: closes without a byte
		}
	}()
	r := Probe(context.Background(), probeOpts(l.Addr().(*net.TCPAddr).Port, func(o *Options) {
		o.Profile = ProfileThorough
		o.Require = RequireHybrid
		o.Score = true
	}))
	time.Sleep(100 * time.Millisecond)
	if got := n.Load(); got != 3 {
		t.Errorf("a non-TLS target cost %d connections, want 3", got)
	}
	if r.Posture != check.PostureUnknown || r.Mode != check.ModeUnknown || r.Fallback != check.FallbackUnknown {
		t.Errorf("posture %s mode %s fallback %s, want all unknown", r.Posture, r.Mode, r.Fallback)
	}
	for _, res := range r.Results {
		if res.Status == check.Pass || res.Status == check.Fail || res.Status == check.Warn {
			t.Errorf("%s = %s on a target that never spoke TLS", res.ID, res.Status)
		}
	}
	present(t, r, map[string]check.Status{"TLS-REQUIRE": check.Unknown, "TLS-KEX-X25519MLKEM768": check.Unknown})
	if r.Score != nil {
		t.Errorf("nothing completed, so no score: %+v", r.Score)
	}
	joined := strings.Join(r.Notes, "\n")
	if !strings.Contains(joined, "skipped") || !strings.Contains(joined, "score not computed") {
		t.Errorf("notes should explain the skip and the missing score: %v", r.Notes)
	}
}

// gaugeDialer records how many connections are open at the same time.
type gaugeDialer struct {
	open, max atomic.Int32
}

type gaugeConn struct {
	net.Conn
	d    *gaugeDialer
	once sync.Once
}

func (c *gaugeConn) Close() error {
	c.once.Do(func() { c.d.open.Add(-1) })
	return c.Conn.Close()
}

func (d *gaugeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	n := d.open.Add(1)
	for {
		m := d.max.Load()
		if n <= m || d.max.CompareAndSwap(m, n) {
			break
		}
	}
	return &gaugeConn{Conn: c, d: d}, nil
}

func TestProbePerTargetBoundsConcurrency(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	for _, limit := range []int{1, 2} {
		g := &gaugeDialer{}
		r := Probe(context.Background(), probeOpts(port, func(o *Options) {
			o.Dialer, o.PerTarget, o.Profile = g, limit, ProfileThorough
		}))
		if got := int(g.max.Load()); got < 1 || got > limit {
			t.Errorf("PerTarget=%d: %d connections were open at once", limit, got)
		}
		if r.Posture != check.PosturePQ {
			t.Errorf("PerTarget=%d: posture %s; serial probing must not change the verdict", limit, r.Posture)
		}
	}
	// The default allows parallel probes, so the bound is not an accident of the test server.
	g := &gaugeDialer{}
	Probe(context.Background(), probeOpts(port, func(o *Options) { o.Dialer = g }))
	if g.max.Load() < 2 {
		t.Errorf("default PerTarget never ran two probes at once (max %d)", g.max.Load())
	}
}

// proxy forwards connections to upstream; decide may refuse a connection
// after reading its first TLS record header.
func proxy(t *testing.T, upstream string, decide func(n int, recordLen int) bool) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var count atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n := int(count.Add(1))
			go func() {
				defer c.Close()
				hdr := make([]byte, 5)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				if !decide(n, int(hdr[3])<<8|int(hdr[4])) {
					return // dropped: the client sees EOF
				}
				up, err := net.Dial("tcp", upstream)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = up.Write(hdr)
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestProbeRetriesTransientDrops(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	upstream := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	flaky := proxy(t, upstream, func(n, _ int) bool { return n > 2 }) // the first two connections are cut
	r := Probe(context.Background(), probeOpts(flaky, func(o *Options) { o.Retries = 2 }))
	if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred {
		t.Fatalf("with retries the cut connections must not matter: posture %s mode %s", r.Posture, r.Mode)
	}
}

func TestProbeDoesNotRetryAlerts(t *testing.T) {
	var counts [2]int32
	for i, retries := range []int{0, 3} {
		port, cl := startCounting(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
		r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Retries = retries }))
		if r.Posture != check.PostureClassical {
			t.Fatalf("retries=%d: posture %s", retries, r.Posture)
		}
		counts[i] = cl.n.Load()
	}
	if counts[0] != counts[1] {
		t.Errorf("alerts were retried: %d connections without retries, %d with", counts[0], counts[1])
	}
}

func TestProbeLargeClientHelloFilter(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	upstream := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	// A device that drops any ClientHello larger than a classical one.
	filtered := proxy(t, upstream, func(_, recordLen int) bool { return recordLen <= 1000 })
	r := Probe(context.Background(), probeOpts(filtered, nil))
	present(t, r, map[string]check.Status{
		"TLS-KEX-X25519MLKEM768": check.Unknown, // silence is not a refusal
		"TLS-LARGE-CH":           check.Warn,    // run without --profile thorough because the symptom appeared
	})
	if r.Posture == check.PostureClassical {
		t.Errorf("a filter that drops large hellos must not turn a server classical (posture %s)", r.Posture)
	}
	if res := r.Find("TLS-LARGE-CH"); res != nil && res.Fix == "" {
		t.Error("the large-ClientHello finding needs a fix")
	}
	// Splitting cannot explain a failed hybrid probe (clients send it in one
	// record), so the symptom does not pull in the split-record probe.
	absent(t, r, "TLS-SPLIT-CH")
}

func TestProbeSplitClientHelloFilter(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	upstream := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	// A device that drops a ClientHello whose first record ends before the
	// message does; here only the split probe's first record is that long.
	filtered := proxy(t, upstream, func(_, recordLen int) bool { return recordLen != splitRecordBytes })
	r := Probe(context.Background(), probeOpts(filtered, func(o *Options) { o.Profile = ProfileThorough }))
	present(t, r, map[string]check.Status{"TLS-LARGE-CH": check.Pass, "TLS-SPLIT-CH": check.Warn})
	if r.Posture != check.PosturePQ {
		t.Errorf("a device that drops split hellos must not change the posture (got %s)", r.Posture)
	}
	if res := r.Find("TLS-SPLIT-CH"); res != nil && (res.Fix == "" || !strings.Contains(res.Detail, "cannot reassemble")) {
		t.Errorf("split-record finding: %+v", res)
	}
}

func TestProbeDialsTheIPButSendsTheHostAsSNI(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	port, _ := startCounting(t, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		seen[h.ServerName]++
		mu.Unlock()
		return nil, nil
	}})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) {
		// Standard profile: the SSL 3.0 probe of the thorough profile cannot carry
		// an SNI extension at all (SSL 3.0 has no extensions).
		o.Host, o.IP = "pq.example.test", "127.0.0.1"
	}))
	if r.IP != "127.0.0.1" || !strings.HasPrefix(r.Target, "pq.example.test:") {
		t.Errorf("report names %q / %q", r.Target, r.IP)
	}
	if r.Posture != check.PosturePQ {
		t.Errorf("posture %s", r.Posture)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen["pq.example.test"] < 10 {
		t.Errorf("every probe, raw and library, must send the host name as SNI: %v", seen)
	}
}

func TestProbeScoreIsOptIn(t *testing.T) {
	port, _ := startCounting(t, &tls.Config{})
	r := Probe(context.Background(), probeOpts(port, func(o *Options) { o.Score = true }))
	if r.Score == nil || r.Score.Max != 100 || r.Score.Total < 0 || r.Score.Total > 100 || r.Score.Grade == "" || len(r.Score.Parts) != 4 {
		t.Fatalf("unexpected score %+v", r.Score)
	}
	if r.Score.Parts[0].Points != 45 {
		t.Errorf("a negotiated hybrid group earns the full key-exchange share, got %+v", r.Score.Parts[0])
	}
}
