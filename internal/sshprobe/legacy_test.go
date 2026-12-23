package sshprobe

import (
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestLegacyResult(t *testing.T) {
	old := &KexInit{
		Kex:      []string{"curve25519-sha256", "diffie-hellman-group14-sha1", "gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g==", "kex-strict-s-v00@openssh.com"},
		HostKeys: []string{"ssh-ed25519", "ssh-rsa"},
		EncC2S:   []string{"aes128-ctr", "3des-cbc"}, EncS2C: []string{"aes128-ctr", "3des-cbc"},
		MacC2S: []string{"hmac-sha2-256", "hmac-sha1"}, MacS2C: []string{"hmac-sha2-256"},
	}
	r := legacyResult(old)
	if r.Status != check.Warn {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{"diffie-hellman-group14-sha1 (SHA-1)", "gss-group14-sha1-", "ssh-rsa (SHA-1 signatures)", "3des-cbc (112-bit, 64-bit block)", "hmac-sha1 (SHA-1)"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, r.Detail)
		}
	}
	if strings.Count(r.Detail, "3des-cbc") != 1 {
		t.Errorf("a cipher in both directions is listed once: %s", r.Detail)
	}
	for _, d := range []string{"KexAlgorithms", "HostKeyAlgorithms", "Ciphers", "MACs"} {
		if !strings.Contains(r.Fix, d) {
			t.Errorf("fix lacks %s: %s", d, r.Fix)
		}
	}
	modern := &KexInit{Kex: []string{"mlkem768x25519-sha256"}, HostKeys: []string{"ssh-ed25519", "rsa-sha2-512"},
		EncC2S: []string{"chacha20-poly1305@openssh.com"}, MacC2S: []string{"hmac-sha2-256-etm@openssh.com"}}
	if r := legacyResult(modern); r.Status != check.Pass {
		t.Fatalf("modern: %+v", r)
	}
}
