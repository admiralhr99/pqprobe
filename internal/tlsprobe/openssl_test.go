package tlsprobe

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// These tests run the whole probe against a local OpenSSL s_server (3.5 or
// newer: ML-KEM and ML-DSA), an implementation this tool did not write. They
// run only when PQPROBE_OPENSSL names the binary, e.g.
//
//	PQPROBE_OPENSSL=/opt/homebrew/bin/openssl go test ./internal/tlsprobe/
//
// s_server -www serves one connection at a time, so every probe here runs with
// PerTarget=1 (which is also what makes the semaphore load-bearing).

func opensslBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("PQPROBE_OPENSSL")
	if bin == "" {
		t.Skip("PQPROBE_OPENSSL is not set")
	}
	return bin
}

func opensslRun(t *testing.T, bin string, args ...string) error {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		t.Logf("openssl %v: %v\n%s", args, err, out)
	}
	return err
}

type pemPair struct{ cert, key string }

func makeCert(t *testing.T, bin string, newkey ...string) pemPair {
	t.Helper()
	dir := t.TempDir()
	p := pemPair{cert: filepath.Join(dir, "c.pem"), key: filepath.Join(dir, "k.pem")}
	args := append([]string{"req", "-x509"}, newkey...)
	args = append(args, "-nodes", "-keyout", p.key, "-out", p.cert, "-subj", "/CN=localhost", "-days", "2")
	if err := opensslRun(t, bin, args...); err != nil {
		t.Skipf("this OpenSSL cannot create the certificate (%v): %v", newkey, err)
	}
	return p
}

func startOpenSSL(t *testing.T, bin string, c pemPair, groups string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	cmd := exec.Command(bin, "s_server", "-accept", addr, "-www", "-quiet", "-tls1_3",
		"-cert", c.cert, "-key", c.key, "-groups", groups)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = conn.Close()
			_, p, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(p)
			return port
		}
	}
	t.Fatalf("s_server did not start: %s", log.String())
	return 0
}

func opensslProbe(port int, mutate func(*Options)) *check.Report {
	o := Options{
		Host: "127.0.0.1", Port: port, Timeout: 5 * time.Second, Dialer: &net.Dialer{},
		Profile: ProfileThorough, PerTarget: 1,
	}
	if mutate != nil {
		mutate(&o)
	}
	return Probe(context.Background(), o)
}

func TestOpenSSLHybridAndPureGroups(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
		"X25519MLKEM768:MLKEM768:MLKEM1024:MLKEM512:X25519")
	r := opensslProbe(port, func(o *Options) { o.Score = true })
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s; results %+v", r.Posture, r.Results)
	}
	present(t, r, map[string]check.Status{
		"TLS-KEX-X25519MLKEM768": check.Pass,
		"TLS-PURE-MLKEM768":      check.Pass,
		"TLS-PURE-MLKEM1024":     check.Pass,
		"TLS-PURE-MLKEM512":      check.Pass, // probe-only share: the ServerHello is the evidence
		"TLS-KEX-KYBER-DRAFT":    check.Info, // OpenSSL does not implement the obsolete draft
		"TLS-MLDSA":              check.Info, // an EC certificate cannot satisfy an ML-DSA-only client
		"TLS-10-ACCEPTED":        check.Pass,
		"TLS-SSL3-ACCEPTED":      check.Pass,
		"TLS-LARGE-CH":           check.Pass,
	})
	for _, id := range []string{"TLS-PURE-MLKEM768", "TLS-PURE-MLKEM1024"} {
		if res := r.Find(id); res != nil && res.Evidence != check.EvidenceHandshake {
			t.Errorf("%s: a verified Finished is a completed handshake, got evidence %q", id, res.Evidence)
		}
	}
	// HelloRetryRequest and group preference depend on the server's policy, but
	// they must be answered, never inconclusive, against a conforming server.
	for _, id := range []string{"TLS-HRR", "TLS-HRR-FORCED", "TLS-GROUP-PREF"} {
		res := r.Find(id)
		if res == nil {
			t.Errorf("%s missing", id)
			continue
		}
		if res.Status == check.Unknown || res.Status == check.Fail {
			t.Errorf("%s = %s against OpenSSL: %s (raw %q)", id, res.Status, res.Detail, res.Raw)
		}
	}
	if r.Score == nil || r.Score.Parts[0].Points != 45 {
		t.Errorf("a PQ group earns the key-exchange share: %+v", r.Score)
	}
}

func TestOpenSSLHybridRequiredServer(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"), "X25519MLKEM768")
	for _, req := range []string{RequireHybrid, RequirePQOnly} {
		r := opensslProbe(port, func(o *Options) { o.Require = req; o.Profile = ProfileStandard })
		if r.Mode != check.ModeHybridRequired || r.Fallback != check.FallbackRefused {
			t.Fatalf("--require %s: mode %s fallback %s; results %+v", req, r.Mode, r.Fallback, r.Results)
		}
		present(t, r, map[string]check.Status{"TLS-REQUIRE": check.Pass, "TLS-KEX-X25519MLKEM768": check.Pass})
	}
}

func TestOpenSSLPureOnlyServer(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"), "MLKEM768")
	r := opensslProbe(port, func(o *Options) { o.Require = RequirePQOnly; o.Profile = ProfileStandard })
	if r.Mode != check.ModePurePQRequired || r.Fallback != check.FallbackRefused || r.Posture != check.PosturePQ {
		t.Fatalf("mode %s fallback %s posture %s; results %+v", r.Mode, r.Fallback, r.Posture, r.Results)
	}
	// Only the raw pure-ML-KEM probe completes, so the certificate checks
	// must read its chain: TLS-CERT-CHAIN and --score do, and so must these.
	present(t, r, map[string]check.Status{"TLS-PURE-MLKEM768": check.Pass, "TLS-REQUIRE": check.Pass,
		"TLS-CERT": check.Info, "TLS-CHAIN-P256-CA": check.Info})
	if res := r.Find("TLS-CERT"); res != nil && !strings.Contains(res.Detail, "ECDSA-P-384") {
		t.Errorf("TLS-CERT should describe the P-384 leaf: %q", res.Detail)
	}
	if res := r.Find("TLS-KEX-X25519MLKEM768"); res == nil || res.Status == check.Pass {
		t.Errorf("the hybrid group is not offered by this server: %+v", res)
	}
	r = opensslProbe(port, func(o *Options) { o.Require = RequireHybrid; o.Profile = ProfileStandard })
	present(t, r, map[string]check.Status{"TLS-REQUIRE": check.Fail})
}

func TestOpenSSLClassicalServer(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"), "X25519:secp256r1")
	r := opensslProbe(port, func(o *Options) { o.Require = RequireHybrid })
	if r.Posture != check.PostureClassical || r.Mode != check.ModeClassicalOnly {
		t.Fatalf("posture %s mode %s; results %+v", r.Posture, r.Mode, r.Results)
	}
	present(t, r, map[string]check.Status{
		"TLS-KEX-X25519MLKEM768": check.Fail, "TLS-PURE-MLKEM768": check.Info, "TLS-REQUIRE": check.Fail,
	})
}

// A server that only holds an ML-DSA certificate refuses every hello that does
// not accept ML-DSA signatures. Its alerts say nothing about key-exchange
// groups, so the group results must be unknown, not failures; the ML-DSA probe
// is the only one that can complete, and it must report the chain.
func TestOpenSSLMLDSAOnlyServer(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ml-dsa-65"), "X25519MLKEM768:X25519")
	r := opensslProbe(port, func(o *Options) { o.Require = RequireHybrid })
	present(t, r, map[string]check.Status{
		"TLS-13":                 check.Pass,
		"TLS-MLDSA":              check.Pass,
		"TLS-CERT-CHAIN":         check.Pass,
		"TLS-CERT":               check.Info,
		"TLS-CHAIN-P256-CA":      check.Info,
		"TLS-KEX-X25519MLKEM768": check.Unknown,
		"TLS-REQUIRE":            check.Unknown,
	})
	if r.Posture == check.PostureClassical {
		t.Errorf("an ML-DSA-only server must not be called classical (posture %s)", r.Posture)
	}
	if r.Mode != check.ModeUnknown {
		t.Errorf("mode %s, want unknown", r.Mode)
	}
	if res := r.Find("TLS-MLDSA"); res != nil && !strings.Contains(res.Detail, "mldsa65") {
		t.Errorf("the signature scheme should be named: %q", res.Detail)
	}
	if res := r.Find("TLS-MLDSA"); res != nil && !strings.Contains(res.Detail, "verified with the certificate's ML-DSA key") {
		t.Errorf("OpenSSL's ML-DSA CertificateVerify must verify: %q", res.Detail)
	}
	if r.Auth != check.AuthPQ {
		t.Errorf("an ML-DSA-only server with an ML-DSA chain: auth %s, want pq", r.Auth)
	}
	if res := r.Find("TLS-CERT-CHAIN"); res != nil && !strings.Contains(res.Detail, "ML-DSA") {
		t.Errorf("the chain should be an ML-DSA chain: %q", res.Detail)
	}
	if res := r.Find("TLS-CERT"); res != nil && !strings.Contains(res.Detail, LeafKeyPrefix+"ML-DSA-65, signature ML-DSA-65") {
		t.Errorf("TLS-CERT should name ML-DSA-65, not 0: %q", res.Detail)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "ML-DSA") {
		t.Errorf("a note should explain why the group results are unknown: %v", r.Notes)
	}
}

// A server that offers only MLKEM512 never completes a handshake with pqprobe
// (the share has no private key), so the evidence for the group is the
// ServerHello, and the refusals of every other group cannot be attributed: the
// posture is post-quantum, the mode stays unknown.
func TestOpenSSLPure512OnlyServer(t *testing.T) {
	bin := opensslBin(t)
	port := startOpenSSL(t, bin, makeCert(t, bin, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"), "MLKEM512")
	r := opensslProbe(port, nil)
	res := r.Find("TLS-PURE-MLKEM512")
	if res == nil || res.Status != check.Pass || res.Evidence != check.EvidenceKeyShare {
		t.Fatalf("TLS-PURE-MLKEM512 = %+v; results %+v", res, r.Results)
	}
	if r.Posture != check.PosturePQ {
		t.Errorf("a server that accepts a pure ML-KEM group is post-quantum, got %s", r.Posture)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "rests only on a probe-only group") {
		t.Errorf("the probe-only evidence must be called out: %v", r.Notes)
	}
	if r.Mode != check.ModeUnknown {
		t.Errorf("no handshake completes, so refusals cannot be attributed and the mode is unknown, got %s", r.Mode)
	}
	for _, id := range []string{"TLS-KEX-X25519MLKEM768", "TLS-PURE-MLKEM768", "TLS-PURE-MLKEM1024"} {
		if res := r.Find(id); res == nil || res.Status != check.Unknown {
			t.Errorf("%s must be unknown (the alert cannot be attributed), got %+v", id, res)
		}
	}
}
