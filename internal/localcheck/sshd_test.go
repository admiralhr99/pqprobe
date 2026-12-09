package localcheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sysrun"
)

type sshdRun struct {
	out  string
	exit int
	err  error
	args []string
}

func (s *sshdRun) Run(_ context.Context, name string, args ...string) ([]byte, int, error) {
	s.args = append([]string{name}, args...)
	return []byte(s.out), s.exit, s.err
}

func pubFiles(types map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if t, ok := types[strings.TrimSuffix(p, ".pub")]; ok {
			return []byte(t + " AAAA comment\n"), nil
		}
		return nil, os.ErrNotExist
	}
}

const sshdT = `port 22
kexalgorithms %KEX%
hostkeyalgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512%HKA%
pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512%PKA%
hostkey /etc/ssh/ssh_host_ed25519_key
hostkey /etc/ssh/ssh_host_rsa_key
`

func sshdOut(kex, hka, pka string) string {
	return strings.NewReplacer("%KEX%", kex, "%HKA%", hka, "%PKA%", pka).Replace(sshdT)
}

func TestSSHDKex(t *testing.T) {
	files := pubFiles(map[string]string{"/etc/ssh/ssh_host_ed25519_key": "ssh-ed25519", "/etc/ssh/ssh_host_rsa_key": "ssh-rsa"})
	for _, tc := range []struct {
		name, kex string
		want      check.Status
		posture   check.Posture
	}{
		{"stock hybrid", "mlkem768x25519-sha256,curve25519-sha256", check.Pass, check.PosturePQ},
		{"sntrup only", "sntrup761x25519-sha512@openssh.com,curve25519-sha256", check.Pass, check.PosturePQ},
		{"nistp256 hybrid only", "mlkem768nistp256-sha256,curve25519-sha256", check.Warn, check.PosturePartial},
		{"classical", "curve25519-sha256,ecdh-sha2-nistp256", check.Fail, check.PostureClassical},
	} {
		run := &sshdRun{out: sshdOut(tc.kex, "", "")}
		r := SSHD(context.Background(), run, SSHDOptions{ReadFile: files})
		if res := r.Find("SSHD-KEX"); res == nil || res.Status != tc.want || r.Posture != tc.posture {
			t.Errorf("%s: %+v posture %s", tc.name, res, r.Posture)
		}
		if r.Auth != check.AuthClassical {
			t.Errorf("%s: auth %s", tc.name, r.Auth)
		}
	}
}

func TestSSHDHostKeysAndMatch(t *testing.T) {
	pqFiles := pubFiles(map[string]string{"/etc/ssh/ssh_host_ed25519_key": "ssh-mldsa44-ed25519", "/etc/ssh/ssh_host_rsa_key": "ssh-rsa"})
	run := &sshdRun{out: sshdOut("mlkem768x25519-sha256", ",ssh-mldsa44-ed25519", ",ssh-mldsa44-ed25519")}
	r := SSHD(context.Background(), run, SSHDOptions{ReadFile: pqFiles, Match: "user=root,host=h,addr=192.0.2.1", Config: "/etc/ssh/sshd_config"})
	if r.Find("SSHD-HOSTKEYS").Status != check.Pass || r.Auth != check.AuthPQAvailable {
		t.Fatalf("%+v auth %s", r.Find("SSHD-HOSTKEYS"), r.Auth)
	}
	if !strings.Contains(r.Find("SSHD-PUBKEY-PQ").Detail, "ssh-mldsa44-ed25519") {
		t.Fatal(r.Find("SSHD-PUBKEY-PQ").Detail)
	}
	if got := strings.Join(run.args[1:], " "); got != "-T -f /etc/ssh/sshd_config -C user=root,host=h,addr=192.0.2.1" {
		t.Fatalf("args %q", got)
	}
	if strings.Contains(strings.Join(r.Notes, " "), "Global configuration only") {
		t.Fatal("the Match note must go when a spec is given")
	}

	// A PQ host key that HostKeyAlgorithms never lets the server use.
	run = &sshdRun{out: sshdOut("mlkem768x25519-sha256", "", "")}
	if res := SSHD(context.Background(), run, SSHDOptions{ReadFile: pqFiles}).Find("SSHD-HOSTKEYS"); res.Status != check.Warn {
		t.Fatalf("%+v", res)
	}
	// .pub files not readable: unknown, never classical.
	if r := SSHD(context.Background(), run, SSHDOptions{}); r.Find("SSHD-HOSTKEYS").Status != check.Unknown || r.Auth != check.AuthUnknown {
		t.Fatalf("%+v %s", r.Find("SSHD-HOSTKEYS"), r.Auth)
	}
	// One readable PQ key plus one unreadable .pub: pq-available, never pq.
	partialPQ := pubFiles(map[string]string{"/etc/ssh/ssh_host_ed25519_key": "ssh-mldsa44-ed25519"})
	run = &sshdRun{out: sshdOut("mlkem768x25519-sha256", ",ssh-mldsa44-ed25519", "")}
	if r := SSHD(context.Background(), run, SSHDOptions{ReadFile: partialPQ}); r.Auth != check.AuthPQAvailable {
		t.Fatalf("auth = %s, want %s", r.Auth, check.AuthPQAvailable)
	}
}

func TestSSHDCapitalisedKeywords(t *testing.T) {
	out := "Port 22\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nHostKey /k\n"
	r := SSHD(context.Background(), &sshdRun{out: out}, SSHDOptions{ReadFile: pubFiles(map[string]string{"/k": "ssh-ed25519"})})
	if r.Find("SSHD-KEX").Status != check.Pass {
		t.Fatalf("%+v", r.Results)
	}
}

func TestSSHDUnavailable(t *testing.T) {
	for name, run := range map[string]*sshdRun{
		"no host keys":  {out: "sshd: no hostkeys available -- exiting.\n", exit: 1},
		"not installed": {err: errors.New("executable file not found"), exit: -1},
	} {
		r := SSHD(context.Background(), run, SSHDOptions{})
		res := r.Find("SSHD-CONFIG")
		if res == nil || res.Status != check.Unknown || r.Posture != check.PostureUnknown {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Against the real sshd -T: a private config with a generated host key, read
// without root.
func TestSSHDOracle(t *testing.T) {
	sshd := os.Getenv("PQPROBE_SSHD")
	keygen, err := exec.LookPath("ssh-keygen")
	if sshd == "" || err != nil {
		t.Skip("set PQPROBE_SSHD (and have ssh-keygen) to run the sshd -T oracle test")
	}
	dir := t.TempDir()
	hk := filepath.Join(dir, "hk")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hk).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	cfg := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfg, []byte("HostKey "+hk+"\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshdPaths = append([]string{sshd}, sshdPaths...)
	defer func() { sshdPaths = sshdPaths[1:] }()
	r := SSHD(context.Background(), sysrun.Exec{}, SSHDOptions{Config: cfg, ReadFile: os.ReadFile})
	for _, res := range r.Results {
		t.Logf("%-16s %-7s %s", res.ID, res.Status, res.Detail)
	}
	if r.Find("SSHD-KEX").Status != check.Pass || r.Find("SSHD-HOSTKEYS").Detail != "host keys: ssh-ed25519; none post-quantum. Signatures only need to resist a quantum attacker at connection time, so key exchange comes first" {
		t.Fatalf("%+v", r.Results)
	}
}
