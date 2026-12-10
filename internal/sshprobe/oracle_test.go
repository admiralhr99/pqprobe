package sshprobe

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Oracle tests run pqprobe's confirming exchange against a real OpenSSH
// daemon, the only way to know the exchange hash, the secret derivation and the
// message layouts agree with an independent implementation. Set PQPROBE_SSHD to
// an sshd binary (for example /usr/sbin/sshd on macOS) and have ssh-keygen on
// PATH or in PQPROBE_SSHKEYGEN. Each daemon listens on 127.0.0.1 on a free
// port as the current, unprivileged user with throwaway host keys and is killed
// when its test ends. Nothing here touches any other host.

var (
	oracleOnce sync.Once
	oracleDir  string
	oracleKeys map[string]string
	oracleErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if oracleDir != "" {
		_ = os.RemoveAll(oracleDir)
	}
	os.Exit(code)
}

func oracleTools(t *testing.T) (sshd, keygen string) {
	t.Helper()
	sshd = os.Getenv("PQPROBE_SSHD")
	if sshd == "" {
		t.Skip("set PQPROBE_SSHD to an sshd binary (e.g. /usr/sbin/sshd) to run the OpenSSH oracle tests")
	}
	keygen = os.Getenv("PQPROBE_SSHKEYGEN")
	if keygen == "" {
		p, err := exec.LookPath("ssh-keygen")
		if err != nil {
			t.Fatalf("PQPROBE_SSHD is set but ssh-keygen is not available: %v", err)
		}
		keygen = p
	}
	return sshd, keygen
}

func oracleHostKeys(t *testing.T, keygen string) map[string]string {
	t.Helper()
	oracleOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pqprobe-oracle-")
		if err != nil {
			oracleErr = err
			return
		}
		oracleDir = dir
		oracleKeys = map[string]string{}
		for name, args := range map[string][]string{
			"ed25519":    {"-t", "ed25519"},
			"ecdsa-p256": {"-t", "ecdsa", "-b", "256"},
			"ecdsa-p384": {"-t", "ecdsa", "-b", "384"},
			"rsa-3072":   {"-t", "rsa", "-b", "3072"},
		} {
			p := filepath.Join(dir, name)
			out, err := exec.Command(keygen, append([]string{"-q", "-N", "", "-f", p}, args...)...).CombinedOutput()
			if err != nil {
				oracleErr = fmt.Errorf("ssh-keygen %s: %v: %s", name, err, out)
				return
			}
			oracleKeys[name] = p
		}
	})
	if oracleErr != nil {
		t.Fatal(oracleErr)
	}
	return oracleKeys
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startSSHD runs sshd with the given host keys and KexAlgorithms. It returns
// the port, or a reason when this sshd build rejects the configuration (for
// example a method it does not implement).
func startSSHD(t *testing.T, sshd string, hostKeys []string, kex string) (int, string) {
	t.Helper()
	return startSSHDWith(t, sshd, hostKeys, kex, "")
}

// startSSHDWith is startSSHD with extra sshd_config lines.
func startSSHDWith(t *testing.T, sshd string, hostKeys []string, kex, extra string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	var cfg strings.Builder
	fmt.Fprintf(&cfg, "Port %d\nListenAddress 127.0.0.1\nPidFile %s\nUsePAM no\nKexAlgorithms %s\n", port, filepath.Join(dir, "pid"), kex)
	for _, k := range hostKeys {
		fmt.Fprintf(&cfg, "HostKey %s\n", k)
	}
	cfg.WriteString(extra)
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sshd, "-t", "-f", path).CombinedOutput(); err != nil {
		return 0, "this sshd build rejects the configuration: " + strings.TrimSpace(string(out))
	}

	logs := &lockedBuf{}
	cmd := exec.Command(sshd, "-D", "-e", "-f", path)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
		if t.Failed() {
			t.Logf("sshd log:\n%s", logs.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case <-done:
			t.Fatalf("sshd exited early:\n%s", logs.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return port, ""
		}
	}
	t.Fatalf("sshd did not start listening:\n%s", logs.String())
	return 0, ""
}

func oracleOpts(port int) Options {
	return Options{Host: "127.0.0.1", Port: port, Timeout: 5 * time.Second, Dialer: &net.Dialer{}, Confirm: true}
}

func TestOracleHybridMethodsAndHostKeys(t *testing.T) {
	sshd, keygen := oracleTools(t)
	keys := oracleHostKeys(t, keygen)
	wantAlg := map[string]string{
		"ed25519": "ssh-ed25519", "ecdsa-p256": "ecdsa-sha2-nistp256", "ecdsa-p384": "ecdsa-sha2-nistp384",
		"rsa-3072": "rsa-sha2-512", // sshd lists rsa-sha2-512 first and pqprobe offers it first
	}
	// server value sizes: PQ ciphertext plus the classical public value
	wantLen := map[string]int{
		"mlkem768x25519-sha256":              1120,
		"mlkem768nistp256-sha256":            1153,
		"mlkem1024nistp384-sha384":           1665,
		"sntrup761x25519-sha512":             1071,
		"sntrup761x25519-sha512@openssh.com": 1071,
	}
	for _, m := range hybridMethods {
		for _, kt := range []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "rsa-3072"} {
			t.Run(m.name+"/"+kt, func(t *testing.T) {
				port, why := startSSHD(t, sshd, []string{keys[kt]}, m.name+",curve25519-sha256")
				if why != "" {
					t.Skip(why)
				}
				ex := runExchange(context.Background(), oracleOpts(port), m, nil)
				if ex.outcome != OutcomeVerified {
					t.Fatalf("outcome %s: %s | %s", ex.outcome, ex.detail, ex.raw)
				}
				if ex.hostKey.Alg != wantAlg[kt] || ex.replyLen != wantLen[m.name] {
					t.Fatalf("host key %+v, server value %d bytes (want %s, %d)", ex.hostKey, ex.replyLen, wantAlg[kt], wantLen[m.name])
				}
			})
		}
	}
}

func TestOracleClassicalControl(t *testing.T) {
	sshd, keygen := oracleTools(t)
	key := oracleHostKeys(t, keygen)["ed25519"]
	wantLen := map[string]int{
		"curve25519-sha256":            32,
		"curve25519-sha256@libssh.org": 32,
		"ecdh-sha2-nistp256":           65,
		"ecdh-sha2-nistp384":           97,
	}
	for _, m := range controlMethods {
		t.Run(m.name, func(t *testing.T) {
			port, why := startSSHD(t, sshd, []string{key}, m.name)
			if why != "" {
				t.Skip(why)
			}
			ex := runExchange(context.Background(), oracleOpts(port), m, nil)
			if ex.outcome != OutcomeVerified || ex.replyLen != wantLen[m.name] {
				t.Fatalf("%+v", ex)
			}
		})
	}
}

func TestOracleUnsupportedMethodIsARefusal(t *testing.T) {
	sshd, keygen := oracleTools(t)
	port, why := startSSHD(t, sshd, []string{oracleHostKeys(t, keygen)["ed25519"]}, "curve25519-sha256")
	if why != "" {
		t.Skip(why)
	}
	ex := runExchange(context.Background(), oracleOpts(port), hybridMethods[0], nil)
	if ex.outcome != OutcomeRefused {
		t.Fatalf("%+v", ex)
	}
	t.Logf("sshd's refusal of a method it does not offer: explicit=%v detail=%q raw=%q", ex.explicit, ex.detail, ex.raw)
}

func TestOracleProbe(t *testing.T) {
	sshd, keygen := oracleTools(t)
	port, why := startSSHD(t, sshd, []string{oracleHostKeys(t, keygen)["ed25519"]},
		"mlkem768x25519-sha256,mlkem768nistp256-sha256,sntrup761x25519-sha512,curve25519-sha256")
	if why != "" {
		t.Skip(why)
	}
	rep := Probe(context.Background(), oracleOpts(port))
	got := confirmedBySubject(rep)
	for _, name := range []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512"} {
		if r := got[name]; r.Status != check.Pass || r.Evidence != check.EvidenceHandshake {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	if rep.Posture != check.PosturePQ || rep.Mode != check.ModeHybridPreferred {
		t.Fatalf("posture %s mode %s", rep.Posture, rep.Mode)
	}
	if o := rep.Find("SSH-CLIENT-OUTCOMES"); o == nil || o.Status != check.Pass ||
		!strings.Contains(o.Detail, "OpenSSH 10.0+ default -> mlkem768x25519-sha256 (PQ)") {
		t.Fatalf("%+v", o)
	}
	for _, r := range rep.Results {
		t.Logf("%-20s %-8s %s %s", r.ID, r.Status, r.Subject, r.Detail)
	}
}
