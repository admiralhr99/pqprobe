package sshprobe

import (
	"context"
	"crypto/elliptic"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func tOpts(port int) Options {
	return Options{Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Dialer: &net.Dialer{}, Confirm: true}
}

func method(t *testing.T, name string) kexMethod {
	t.Helper()
	m, ok := hybridByName(name)
	if !ok {
		t.Fatalf("no such method %s", name)
	}
	return m
}

func TestConfirmHybridMethods(t *testing.T) {
	// server value sizes: PQ ciphertext plus the classical public value
	want := map[string]int{
		"mlkem768x25519-sha256":              1088 + 32,
		"mlkem768nistp256-sha256":            1088 + 65,
		"mlkem1024nistp384-sha384":           1568 + 97,
		"sntrup761x25519-sha512":             1039 + 32,
		"sntrup761x25519-sha512@openssh.com": 1039 + 32,
	}
	for _, m := range hybridMethods {
		t.Run(m.name, func(t *testing.T) {
			srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newEd25519HostKey(t)}}
			ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), m, nil)
			if ex.outcome != OutcomeVerified {
				t.Fatalf("outcome %s: %s %s", ex.outcome, ex.detail, ex.raw)
			}
			if ex.replyLen != want[m.name] || ex.hostKey.Alg != "ssh-ed25519" {
				t.Fatalf("reply %d bytes, host key %+v", ex.replyLen, ex.hostKey)
			}
		})
	}
}

func TestConfirmHostKeyTypes(t *testing.T) {
	cases := []struct {
		name string
		key  *testHostKey
		alg  string
	}{
		{"ed25519", newEd25519HostKey(t), "ssh-ed25519"},
		{"ecdsa-p256", newECDSAHostKey(t, elliptic.P256(), "nistp256"), "ecdsa-sha2-nistp256"},
		{"ecdsa-p384", newECDSAHostKey(t, elliptic.P384(), "nistp384"), "ecdsa-sha2-nistp384"},
		{"ecdsa-p521", newECDSAHostKey(t, elliptic.P521(), "nistp521"), "ecdsa-sha2-nistp521"},
		{"rsa-sha2-256", newRSAHostKey(t, "rsa-sha2-256"), "rsa-sha2-256"},
		{"rsa-sha2-512", newRSAHostKey(t, "rsa-sha2-512"), "rsa-sha2-512"},
	}
	m := method(t, "mlkem768x25519-sha256")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{c.key}}
			ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), m, nil)
			if ex.outcome != OutcomeVerified || ex.hostKey.Alg != c.alg {
				t.Fatalf("outcome %s alg %q: %s %s", ex.outcome, ex.hostKey.Alg, ex.detail, ex.raw)
			}
		})
	}
}

func TestConfirmPrefersVerifiableHostKey(t *testing.T) {
	// the server has an unverifiable key listed first and an ed25519 key second:
	// pqprobe offers only what it can verify, so the signature is checked
	m := method(t, "mlkem768x25519-sha256")
	srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newUnverifiableHostKey("sk-ssh-ed25519@openssh.com"), newEd25519HostKey(t)}}
	ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), m, nil)
	if ex.outcome != OutcomeVerified || ex.hostKey.Alg != "ssh-ed25519" {
		t.Fatalf("%+v", ex)
	}
}

func TestConfirmCompressedNISTPoints(t *testing.T) {
	for _, name := range []string{"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
		t.Run(name, func(t *testing.T) {
			m := method(t, name)
			srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newEd25519HostKey(t)}, behave: map[string]behaviour{m.name: behaveCompressed}}
			ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), m, nil)
			if ex.outcome != OutcomeVerified {
				t.Fatalf("outcome %s: %s %s", ex.outcome, ex.detail, ex.raw)
			}
			if ex.replyLen != m.ctLen()+1+(map[string]int{"mlkem768nistp256-sha256": 32, "mlkem1024nistp384-sha384": 48})[name] {
				t.Fatalf("reply length %d is not the compressed form", ex.replyLen)
			}
		})
	}
}

func TestConfirmClassicalControl(t *testing.T) {
	srv := &testSSH{kex: []string{"curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)}}
	ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), controlMethods[0], nil)
	if ex.outcome != OutcomeVerified || ex.replyLen != 32 {
		t.Fatalf("%+v", ex)
	}
}

func TestConfirmUnverifiableHostKeyStaysWeaker(t *testing.T) {
	m := method(t, "mlkem768x25519-sha256")
	srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newUnverifiableHostKey("sk-ssh-ed25519@openssh.com")}}
	ex := runExchange(context.Background(), tOpts(startTestSSH(t, srv)), m, nil)
	if ex.outcome != OutcomeReply || !strings.Contains(ex.detail, "sk-ssh-ed25519@openssh.com") {
		t.Fatalf("%+v", ex)
	}
	res := confirmResult(ex, "")
	if res.Status != check.Pass || res.Evidence != check.EvidenceKeyShare {
		t.Fatalf("%+v", res)
	}
}

func TestConfirmFailureModes(t *testing.T) {
	m := method(t, "mlkem768x25519-sha256")
	run := func(b behaviour, timeout time.Duration) (*exchange, *testSSH) {
		srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newEd25519HostKey(t)}, behave: map[string]behaviour{m.name: b}}
		o := tOpts(startTestSSH(t, srv))
		o.Timeout = timeout
		return runExchange(context.Background(), o, m, nil), srv
	}

	t.Run("bad signature", func(t *testing.T) {
		ex, _ := run(behaveBadSig, 3*time.Second)
		if ex.outcome != OutcomeBadSignature || ex.raw == "" {
			t.Fatalf("%+v", ex)
		}
		if r := confirmResult(ex, ""); r.Status != check.Warn || r.Fix == "" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("short server value", func(t *testing.T) {
		ex, _ := run(behaveShortReply, 3*time.Second)
		if ex.outcome != OutcomeMalformed || ex.raw == "" {
			t.Fatalf("%+v", ex)
		}
	})
	t.Run("garbage reply", func(t *testing.T) {
		ex, _ := run(behaveGarbage, 3*time.Second)
		if ex.outcome != OutcomeMalformed || !strings.Contains(ex.detail, "three length-prefixed strings") {
			t.Fatalf("%+v", ex)
		}
	})
	t.Run("disconnect carries cleaned text", func(t *testing.T) {
		ex, srv := run(behaveDisconnect, 3*time.Second)
		if ex.outcome != OutcomeRefused || !ex.explicit || !strings.Contains(ex.detail, "reason 3") {
			t.Fatalf("%+v", ex)
		}
		if strings.ContainsRune(ex.raw, 0x1b) || !strings.Contains(ex.raw, "key exchange refused") {
			t.Fatalf("raw %q", ex.raw)
		}
		if srv.connections() != 1 {
			t.Fatalf("an explicit refusal must not be repeated, got %d connections", srv.connections())
		}
	})
	t.Run("unimplemented", func(t *testing.T) {
		ex, _ := run(behaveUnimplemented, 3*time.Second)
		if ex.outcome != OutcomeRefused || !ex.explicit {
			t.Fatalf("%+v", ex)
		}
	})
	t.Run("closed connection is repeated once", func(t *testing.T) {
		ex, srv := run(behaveClose, 3*time.Second)
		if ex.outcome != OutcomeRefused || ex.explicit {
			t.Fatalf("%+v", ex)
		}
		if srv.connections() != 2 {
			t.Fatalf("want the refusal confirmed on a second connection, got %d", srv.connections())
		}
	})
	t.Run("no answer is an error, not a refusal", func(t *testing.T) {
		ex, _ := run(behaveSilent, 300*time.Millisecond)
		if ex.outcome != OutcomeError || !ex.retry {
			t.Fatalf("%+v", ex)
		}
		if r := confirmResult(ex, "curve25519-sha256"); r.Status != check.Unknown {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("ignore and debug messages are skipped", func(t *testing.T) {
		ex, _ := run(behaveNoisy, 3*time.Second)
		if ex.outcome != OutcomeVerified {
			t.Fatalf("%+v", ex)
		}
	})
}

func TestConfirmUnreachableIsError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ex := runExchange(context.Background(), tOpts(port), method(t, "mlkem768x25519-sha256"), nil)
	if ex.outcome != OutcomeError {
		t.Fatalf("%+v", ex)
	}
}

func TestConfirmRetriesTransientFault(t *testing.T) {
	m := method(t, "mlkem768x25519-sha256")
	mk := func() (*testSSH, Options) {
		srv := &testSSH{kex: []string{m.name}, hostKeys: []*testHostKey{newEd25519HostKey(t)}, dropN: 1}
		return srv, tOpts(startTestSSH(t, srv))
	}
	_, o := mk()
	if ex := runExchange(context.Background(), o, m, nil); ex.outcome != OutcomeError {
		t.Fatalf("without retries the dropped connection is an error: %+v", ex)
	}
	_, o = mk()
	o.Retries = 1
	if ex := runExchange(context.Background(), o, m, nil); ex.outcome != OutcomeVerified {
		t.Fatalf("one retry should clear the fault: %+v", ex)
	}
}

// ---- Probe-level behaviour ----

func confirmedBySubject(rep *check.Report) map[string]check.Result {
	out := map[string]check.Result{}
	for _, r := range rep.Results {
		if r.ID == "SSH-KEX-CONFIRMED" {
			out[r.Subject] = r
		}
	}
	return out
}

func TestProbeConfirmsEveryAdvertisedHybrid(t *testing.T) {
	srv := &testSSH{
		kex: []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
			"sntrup761x25519-sha512@openssh.com", "kyber768-experimental@example.com", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		hostKeys: []*testHostKey{newEd25519HostKey(t)},
	}
	rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
	got := confirmedBySubject(rep)
	runnable := []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512@openssh.com"}
	for _, name := range runnable {
		r, ok := got[name]
		if !ok || r.Status != check.Pass || r.Evidence != check.EvidenceHandshake {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	un := got["kyber768-experimental@example.com"]
	if un.Status != check.Info || un.Evidence != check.EvidenceAdvertised || !strings.Contains(un.Detail, "advertised only") {
		t.Fatalf("unrunnable: %+v", un)
	}
	if len(got) != 5 {
		t.Fatalf("want one result per advertised PQ method, got %d", len(got))
	}
	if rep.Posture != check.PosturePQ || rep.Mode != check.ModeHybridPreferred {
		t.Fatalf("posture %s mode %s", rep.Posture, rep.Mode)
	}
	// Fetch plus one exchange per runnable method: no control exchange when nothing was refused
	if srv.connections() != 5 {
		t.Fatalf("connections %d", srv.connections())
	}
	// each probe connection offered exactly the method under test
	for _, name := range runnable {
		if srv.offered(name) != 1 {
			t.Fatalf("%s offered %d times", name, srv.offered(name))
		}
	}
}

// OpenSSH 9.9+ lists sntrup761x25519-sha512 and its @openssh.com name side by
// side: one exchange answers for both, under the standard name.
func TestProbeSNTRUPAliasRunsOnce(t *testing.T) {
	srv := &testSSH{
		kex:      []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		hostKeys: []*testHostKey{newEd25519HostKey(t)},
	}
	rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
	got := confirmedBySubject(rep)
	if len(got) != 2 {
		t.Fatalf("want results for mlkem768x25519-sha256 and sntrup761x25519-sha512 only, got %v", got)
	}
	r := got["sntrup761x25519-sha512"]
	if r.Status != check.Pass || r.Evidence != check.EvidenceHandshake || !strings.Contains(r.Detail, "@openssh.com, the same method") {
		t.Fatalf("sntrup761: %+v", r)
	}
	if srv.offered("sntrup761x25519-sha512@openssh.com") != 0 || srv.connections() != 3 {
		t.Fatalf("alias offered %d times, %d connections", srv.offered("sntrup761x25519-sha512@openssh.com"), srv.connections())
	}
}

func TestProbeConfirmIsOptIn(t *testing.T) {
	srv := &testSSH{kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)}}
	o := tOpts(startTestSSH(t, srv))
	o.Confirm = false
	rep := Probe(context.Background(), o)
	if len(confirmedBySubject(rep)) != 0 || srv.connections() != 1 {
		t.Fatalf("results %v, connections %d", confirmedBySubject(rep), srv.connections())
	}
}

func TestProbeRefusalIsFailOnlyWithAControl(t *testing.T) {
	const pq = "mlkem768x25519-sha256"
	t.Run("classical control completed", func(t *testing.T) {
		srv := &testSSH{kex: []string{pq, "curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)},
			behave: map[string]behaviour{pq: behaveDisconnect}}
		rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
		r := confirmedBySubject(rep)[pq]
		if r.Status != check.Fail || r.Evidence != check.EvidenceComparison || !strings.Contains(r.Detail, "curve25519-sha256 completed") {
			t.Fatalf("%+v", r)
		}
		if r.Raw == "" || strings.ContainsRune(r.Raw, 0x1b) {
			t.Fatalf("raw %q", r.Raw)
		}
		if rep.Posture != check.PostureClassical || rep.Mode != check.ModeClassicalOnly || len(rep.Notes) == 0 {
			t.Fatalf("posture %s mode %s notes %v", rep.Posture, rep.Mode, rep.Notes)
		}
	})
	t.Run("no control available", func(t *testing.T) {
		srv := &testSSH{kex: []string{pq}, hostKeys: []*testHostKey{newEd25519HostKey(t)},
			behave: map[string]behaviour{pq: behaveDisconnect}}
		rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
		r := confirmedBySubject(rep)[pq]
		if r.Status != check.Unknown || r.Evidence != "" {
			t.Fatalf("%+v", r)
		}
		if rep.Posture != check.PosturePQ {
			t.Fatalf("an uncontrolled refusal must not change the posture, got %s", rep.Posture)
		}
	})
	t.Run("control also refused", func(t *testing.T) {
		srv := &testSSH{kex: []string{pq, "curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)},
			behave: map[string]behaviour{pq: behaveDisconnect, "curve25519-sha256": behaveDisconnect}}
		rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
		if r := confirmedBySubject(rep)[pq]; r.Status != check.Unknown {
			t.Fatalf("%+v", r)
		}
		if rep.Posture != check.PosturePQ {
			t.Fatalf("posture %s", rep.Posture)
		}
	})
	t.Run("another hybrid is the control", func(t *testing.T) {
		const other = "mlkem768nistp256-sha256"
		srv := &testSSH{kex: []string{pq, other}, hostKeys: []*testHostKey{newEd25519HostKey(t)},
			behave: map[string]behaviour{other: behaveDisconnect}}
		rep := Probe(context.Background(), tOpts(startTestSSH(t, srv)))
		got := confirmedBySubject(rep)
		if got[pq].Status != check.Pass || got[other].Status != check.Fail || !strings.Contains(got[other].Detail, pq+" completed") {
			t.Fatalf("%+v / %+v", got[pq], got[other])
		}
		if rep.Posture != check.PosturePQ {
			t.Fatalf("one working hybrid keeps the posture, got %s", rep.Posture)
		}
		if srv.connections() != 3 {
			t.Fatalf("no extra control exchange was needed, got %d connections", srv.connections())
		}
	})
}

func TestProbeRetriesTheAlgorithmRead(t *testing.T) {
	mk := func(retries int) *check.Report {
		srv := &testSSH{kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)}, dropN: 1}
		o := tOpts(startTestSSH(t, srv))
		o.Confirm, o.Retries = false, retries
		return Probe(context.Background(), o)
	}
	if rep := mk(0); rep.Posture != check.PostureUnknown {
		t.Fatalf("without retries the dropped first connection is unknown, got %s", rep.Posture)
	}
	if rep := mk(1); rep.Posture != check.PosturePQ {
		t.Fatalf("with a retry the read succeeds, got %s", rep.Posture)
	}
}

func TestProbeDialsTheGivenIP(t *testing.T) {
	srv := &testSSH{kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, hostKeys: []*testHostKey{newEd25519HostKey(t)}}
	o := tOpts(startTestSSH(t, srv))
	o.Host, o.IP = "does-not-resolve.invalid", "127.0.0.1"
	rep := Probe(context.Background(), o)
	if rep.Posture != check.PosturePQ || rep.IP != "127.0.0.1" || !strings.HasPrefix(rep.Target, "does-not-resolve.invalid:") {
		t.Fatalf("posture %s ip %q target %q", rep.Posture, rep.IP, rep.Target)
	}
	if r := confirmedBySubject(rep)["mlkem768x25519-sha256"]; r.Status != check.Pass {
		t.Fatalf("%+v", r)
	}
}

func TestProbeCleansServerText(t *testing.T) {
	srv := &testSSH{banner: "SSH-2.0-evil\x1b[2J\x1b]0;pwned\x07", kex: []string{"mlkem768x25519-sha256\x1b[31m", "curve25519-sha256"},
		hostKeys: []*testHostKey{newEd25519HostKey(t)}}
	o := tOpts(startTestSSH(t, srv))
	o.Confirm = false
	rep := Probe(context.Background(), o)
	for _, r := range rep.Results {
		for _, s := range []string{r.Detail, r.Raw, r.Title, r.Subject} {
			if strings.ContainsAny(s, "\x1b\x07") {
				t.Fatalf("%s carries a control character: %q", r.ID, s)
			}
		}
	}
	if b := rep.Find("SSH-BANNER"); b == nil || !strings.Contains(b.Detail, "SSH-2.0-evil") {
		t.Fatalf("%+v", b)
	}
}
