package sshprobe

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func edBlob(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return appendString(appendString(nil, []byte("ssh-ed25519")), pub)
}

func khLineFor(pattern, keyType string, blob []byte) string {
	return pattern + " " + keyType + " " + base64.StdEncoding.EncodeToString(blob) + "\n"
}

func hashedPattern(name string) string {
	salt := make([]byte, 20)
	_, _ = rand.Read(salt)
	m := hmac.New(sha1.New, salt)
	m.Write([]byte(name))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func TestGlobMatch(t *testing.T) {
	for _, tc := range []struct {
		p, s string
		want bool
	}{
		{"example.com", "example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"10.0.0.?", "10.0.0.7", true},
		{"10.0.0.?", "10.0.0.17", false},
		{"[host]:2222", "[host]:2222", true}, // brackets are literal, not a class
		{"[host]:2222", "h", false},
		{"*", "anything", true},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
	} {
		if got := globMatch(tc.p, tc.s); got != tc.want {
			t.Errorf("globMatch(%q, %q) = %v", tc.p, tc.s, got)
		}
	}
}

func TestKnownHostNames(t *testing.T) {
	if got := knownHostNames("Example.COM", 22, ""); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("%v", got)
	}
	got := knownHostNames("example.com", 2222, "192.0.2.1")
	if len(got) != 2 || got[0] != "[example.com]:2222" || got[1] != "[192.0.2.1]:2222" {
		t.Fatalf("%v", got)
	}
}

func TestKnownHostsResult(t *testing.T) {
	blob, other := edBlob(t), edBlob(t)
	names := knownHostNames("srv.example", 22, "")
	parse := func(s string) *KnownHosts {
		k, err := ParseKnownHosts(strings.NewReader(s), "kh")
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []struct {
		name, file string
		want       check.Status
		sub        string
	}{
		{"plain match", khLineFor("srv.example", "ssh-ed25519", blob), check.Pass, "matches line 1"},
		{"hashed match", "# comment\n" + khLineFor(hashedPattern("srv.example"), "ssh-ed25519", blob), check.Pass, "matches line 2"},
		{"pattern list match", khLineFor("other,srv.example,10.0.0.1", "ssh-ed25519", blob), check.Pass, "matches"},
		{"different key of the same type", khLineFor("srv.example", "ssh-ed25519", other), check.Warn, "man in the middle"},
		{"only other key types", khLineFor("srv.example", "ecdsa-sha2-nistp256", other), check.Info, "only with other key types"},
		{"revoked", "@revoked * ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + "\n", check.Fail, "@revoked"},
		{"revoked after match still fails", khLineFor("srv.example", "ssh-ed25519", blob) + "@revoked * ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + "\n", check.Fail, "@revoked"},
		{"negated pattern", khLineFor("*.example,!srv.example", "ssh-ed25519", other), check.Info, "not in known_hosts"},
		{"certificate authority", "@cert-authority *.example ssh-ed25519 " + base64.StdEncoding.EncodeToString(other) + "\n", check.Info, "certificate authority"},
		{"absent", khLineFor("elsewhere", "ssh-ed25519", other), check.Info, "not in known_hosts"},
		{"garbage lines are skipped", "not a line\nhost ssh-ed25519 !!!\n" + khLineFor("srv.example", "ssh-ed25519", blob), check.Pass, "line 3"},
	} {
		got := knownHostsResult(parse(tc.file), names, "ssh-ed25519", blob, check.EvidenceHandshake)
		if got.Status != tc.want || !strings.Contains(got.Detail, tc.sub) || got.ID != "SSH-HOSTKEY-KNOWN" {
			t.Errorf("%s: %s %q", tc.name, got.Status, got.Detail)
		}
		if !strings.Contains(got.Detail, Fingerprint(blob)) && tc.want != check.Pass && tc.name != "certificate authority" {
			t.Errorf("%s: fingerprint missing: %q", tc.name, got.Detail)
		}
	}
}

func TestPreferKnown(t *testing.T) {
	offer := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}
	got := preferKnown(offer, map[string]bool{"ssh-rsa": true})
	if strings.Join(got, ",") != "rsa-sha2-512,rsa-sha2-256,ssh-ed25519,ecdsa-sha2-nistp256" {
		t.Fatalf("%v", got)
	}
	if strings.Join(preferKnown(offer, nil), ",") != strings.Join(offer, ",") {
		t.Fatal("no known types must keep the order")
	}
	if offer[0] != "ssh-ed25519" {
		t.Fatal("preferKnown changed its input")
	}
}

func TestMergeKnownHosts(t *testing.T) {
	dir := t.TempDir()
	userBlob, globalBlob := edBlob(t), edBlob(t)
	userFile := filepath.Join(dir, "known_hosts")
	globalFile := filepath.Join(dir, "ssh_known_hosts")
	if err := os.WriteFile(userFile, []byte(khLineFor("user.example", "ssh-ed25519", userBlob)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(globalFile, []byte(
		khLineFor("global.example", "ssh-ed25519", globalBlob)+
			"@revoked * ssh-ed25519 "+base64.StdEncoding.EncodeToString(userBlob)+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := LoadKnownHosts(userFile)
	if err != nil {
		t.Fatal(err)
	}
	global, err := LoadKnownHosts(globalFile)
	if err != nil {
		t.Fatal(err)
	}
	if MergeKnownHosts() != nil || MergeKnownHosts(nil, nil) != nil {
		t.Fatal("nothing to merge must give nil")
	}

	k := MergeKnownHosts(user, nil, global)
	if k.Path != userFile+", "+globalFile {
		t.Fatalf("Path = %q", k.Path)
	}
	// A host from the global file matches and names its file and line.
	res := knownHostsResult(k, knownHostNames("global.example", 22, ""), "ssh-ed25519", globalBlob, check.EvidenceHandshake)
	if res.Status != check.Pass || !strings.Contains(res.Detail, globalFile+":1") {
		t.Fatalf("global match: %s %q", res.Status, res.Detail)
	}
	// A @revoked line in the global file fails a key the user file trusts, as in ssh.
	rev := knownHostsResult(k, knownHostNames("user.example", 22, ""), "ssh-ed25519", userBlob, check.EvidenceHandshake)
	if rev.Status != check.Fail || !strings.Contains(rev.Detail, globalFile+":2") {
		t.Fatalf("global revocation: %s %q", rev.Status, rev.Detail)
	}
	// One file keeps the short form, whatever its name.
	one := MergeKnownHosts(nil, user)
	res = knownHostsResult(one, knownHostNames("user.example", 22, ""), "ssh-ed25519", userBlob, check.EvidenceHandshake)
	if res.Status != check.Pass || !strings.Contains(res.Detail, "matches line 1") {
		t.Fatalf("single file: %s %q", res.Status, res.Detail)
	}
}

// Against OpenSSH: known_hosts written by ssh-keygen itself (hashed with -H),
// the key sshd really serves must match, and a different key must warn. The
// server has an ed25519 and an ECDSA key; known_hosts holds only the ECDSA
// one, so pqprobe must offer ECDSA first to be able to compare.
func TestOracleKnownHosts(t *testing.T) {
	sshd, keygen := oracleTools(t)
	keys := oracleHostKeys(t, keygen)
	port, why := startSSHD(t, sshd, []string{keys["ed25519"], keys["ecdsa-p256"]}, "mlkem768x25519-sha256,curve25519-sha256")
	if why != "" {
		t.Skip(why)
	}
	pub, err := os.ReadFile(keys["ecdsa-p256"] + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	kh := filepath.Join(t.TempDir(), "known_hosts")
	line := "[127.0.0.1]:" + strconv.Itoa(port) + " " + f[0] + " " + f[1] + "\n"
	if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(keygen, "-H", "-f", kh).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -H: %v %s", err, out)
	}
	if b, _ := os.ReadFile(kh); !strings.HasPrefix(string(b), "|1|") {
		t.Fatalf("not hashed: %s", b)
	}
	k, err := LoadKnownHosts(kh)
	if err != nil {
		t.Fatal(err)
	}
	o := oracleOpts(port)
	o.KnownHosts = k
	rep := Probe(context.Background(), o)
	res := rep.Find("SSH-HOSTKEY-KNOWN")
	if res == nil || res.Status != check.Pass {
		t.Fatalf("%+v", rep.Results)
	}

	// A server without an ML-KEM hybrid still gets its key compared, through
	// one classical exchange.
	cport, why := startSSHD(t, sshd, []string{keys["ecdsa-p256"]}, "curve25519-sha256")
	if why != "" {
		t.Skip(why)
	}
	cl := "[127.0.0.1]:" + strconv.Itoa(cport) + " " + f[0] + " " + f[1] + "\n"
	ckh := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(ckh, []byte(cl), 0o600); err != nil {
		t.Fatal(err)
	}
	co := oracleOpts(cport)
	if co.KnownHosts, err = LoadKnownHosts(ckh); err != nil {
		t.Fatal(err)
	}
	if res := Probe(context.Background(), co).Find("SSH-HOSTKEY-KNOWN"); res == nil || res.Status != check.Pass {
		t.Fatalf("classical-only server: %+v", res)
	}

	// The same host with a key the server does not hold.
	if err := os.WriteFile(kh, []byte(khLineFor("[127.0.0.1]:"+strconv.Itoa(port), "ssh-ed25519", edBlob(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	if o.KnownHosts, err = LoadKnownHosts(kh); err != nil {
		t.Fatal(err)
	}
	if res := Probe(context.Background(), o).Find("SSH-HOSTKEY-KNOWN"); res == nil || res.Status != check.Warn {
		t.Fatalf("%+v", res)
	}
}
