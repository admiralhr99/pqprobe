package sshprobe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestCompositeMessageLayout(t *testing.T) {
	m := compositeMessage([]byte("H"))
	want := len(compositePrefix) + len(compositeLabel) + 1 + 64
	if len(m) != want || !strings.HasPrefix(string(m), compositePrefix+compositeLabel+"\x00") {
		t.Fatalf("M' is %d bytes, want %d: %q", len(m), want, m[:70])
	}
}

func TestMLDSAEd25519RejectsBadLengths(t *testing.T) {
	if err := verifyMLDSAEd25519(make([]byte, 10), []byte("h"), make([]byte, mldsa44SignatureSize+ed25519SigSize)); err == nil {
		t.Fatal("short key accepted")
	}
	if err := verifyMLDSAEd25519(make([]byte, mldsa44PublicKeySize+ed25519KeySize), []byte("h"), make([]byte, 10)); err == nil {
		t.Fatal("short signature accepted")
	}
}

// Against OpenSSH (10.5p1 locally, the current Homebrew release in CI): an
// ML-DSA-44/Ed25519 host key made by ssh-keygen. pqprobe offers the algorithm
// first and verifies OpenSSH's composite signature over the exchange hash.
func TestOracleMLDSAHostKey(t *testing.T) {
	sshd, keygen := oracleTools(t)
	t.Run("ssh-mldsa87-p384", func(t *testing.T) { oracleMLDSAP384(t, sshd, keygen) })
	key := filepath.Join(t.TempDir(), "ssh_host_mldsa44_ed25519_key")
	if out, err := exec.Command(keygen, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("this ssh-keygen cannot make ML-DSA keys: %v %s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	keyType := strings.Fields(string(pub))[0]
	port, why := startSSHDWith(t, sshd, []string{key}, "mlkem768x25519-sha256,curve25519-sha256", "HostKeyAlgorithms "+keyType+"\n")
	if why != "" {
		t.Skip(why)
	}
	ex := runExchange(context.Background(), oracleOpts(port), hybridMethods[0], nil)
	want := OutcomeVerified
	if ex.outcome != want || ex.hostKey.Type != keyType || ex.hostKey.Alg != keyType {
		t.Fatalf("outcome %s (want %s), host key %+v, detail %q raw %q", ex.outcome, want, ex.hostKey, ex.detail, ex.raw)
	}
	rep := Probe(context.Background(), oracleOpts(port))
	if r := rep.Find("SSH-HOSTKEY-PQ"); r == nil || r.Status == check.Info {
		t.Fatalf("PQ host key not reported: %+v", r)
	}
	if rep.Auth != check.AuthPQ {
		t.Fatalf("only a PQ host key is offered: auth %s", rep.Auth)
	}
	// The CBOM writer finds the host key type after ObservedHostKeyMarker.
	if hk := rep.Find("SSH-HOSTKEY-PQ"); hk.Evidence != check.EvidenceHandshake || !strings.Contains(hk.Detail, ObservedHostKeyMarker+keyType+" ") {
		t.Fatalf("verified PQ host key not marked as observed: %+v", hk)
	}
	for _, r := range rep.Results {
		// The CBOM writer finds the verified host-key algorithm after ConfirmedSigPrefix.
		if r.ID == "SSH-KEX-CONFIRMED" && r.Subject == "mlkem768x25519-sha256" &&
			(r.Status != check.Pass || r.Evidence != check.EvidenceHandshake || !strings.HasPrefix(r.Detail, ConfirmedSigPrefix+keyType+" ")) {
			t.Fatalf("%+v", r)
		}
	}
}

func TestStockHostKey(t *testing.T) {
	for server, want := range map[string]string{
		"ssh-ed25519,ssh-mldsa44-ed25519":       "ssh-ed25519",
		"ssh-mldsa44-ed25519,rsa-sha2-512":      "rsa-sha2-512",
		"ssh-mldsa44-ed25519":                   "ssh-mldsa44-ed25519",
		"ssh-mldsa44-ed25519@openssh.com,ssh-x": "",
	} {
		if got := stockHostKey(strings.Split(server, ",")); got != want {
			t.Errorf("%s: got %q, want %q", server, got, want)
		}
	}
	rep := &check.Report{}
	Analyze(rep, "SSH-2.0-x", &KexInit{Kex: []string{"mlkem768x25519-sha256"}, HostKeys: []string{"ssh-ed25519", "ssh-mldsa44-ed25519"}})
	if r := rep.Find("SSH-HOSTKEY-PQ"); r.Status != check.Pass || !strings.Contains(r.Detail, "still picks ssh-ed25519") || rep.Auth != check.AuthPQAvailable {
		t.Fatalf("%s %+v", rep.Auth, r)
	}
	rep = &check.Report{}
	Analyze(rep, "SSH-2.0-x", &KexInit{Kex: []string{"mlkem768x25519-sha256"}, HostKeys: []string{"ssh-mldsa44-ed25519"}})
	if r := rep.Find("SSH-HOSTKEY-PQ"); !strings.Contains(r.Detail, "older than 10.6") || rep.Auth != check.AuthPQ {
		t.Fatalf("%s %+v", rep.Auth, r)
	}
}
