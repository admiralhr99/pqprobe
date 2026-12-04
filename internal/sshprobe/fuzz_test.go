package sshprobe

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func FuzzParseKexInit(f *testing.F) {
	ki, _ := marshalKexInit(&KexInit{Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"},
		EncC2S: []string{"aes128-ctr"}, EncS2C: []string{"aes128-ctr"}, MacC2S: []string{"hmac-sha2-256"}, MacS2C: []string{"hmac-sha2-256"},
		CompC2S: []string{"none"}, CompS2C: []string{"none"}})
	f.Add(ki)
	f.Add([]byte{20})
	f.Add([]byte{20, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, p []byte) {
		if k, err := ParseKexInit(p); err == nil && k != nil {
			rep := check.New("ssh", "fuzz:22")
			Analyze(rep, "SSH-2.0-fuzz", k) // server-supplied names reach the report
		}
	})
}

func FuzzReadPacket(f *testing.F) {
	f.Add([]byte{0, 0, 0, 12, 4, 20, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 2, 9, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = readPacket(bufio.NewReader(bytes.NewReader(b)))
		_, _ = parseDisconnect(append([]byte{msgDisconnect}, b...))
	})
}

// A fuzzed key exchange reply never counts as verified, and the parser of the
// reply (host key blob, server value, signature) never panics.
func FuzzKexReply(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add(append(appendString(nil, []byte("ssh-ed25519")), 0, 0, 0, 32))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, m := range append(append([]kexMethod{}, hybridMethods...), controlMethods...) {
			kc, err := newKexClient(m)
			if err != nil {
				t.Fatal(err)
			}
			ex := kc.finish("SSH-2.0-fuzz", []byte{20}, []byte{20}, append([]byte{msgKexServerReply}, data...), &exchange{method: m.name})
			if ex.outcome == OutcomeVerified {
				t.Fatalf("%s: fuzzed reply verified", m.name)
			}
		}
	})
}

func FuzzVerifyHostSignature(f *testing.F) {
	f.Add(appendString(nil, []byte("ssh-ed25519")), appendString(nil, []byte("ssh-ed25519")), []byte("h"))
	f.Add(appendString(nil, []byte("ecdsa-sha2-nistp256")), []byte{}, []byte{})
	f.Add(appendString(nil, []byte("ssh-rsa")), appendString(nil, []byte("rsa-sha2-256")), []byte("h"))
	for _, name := range []string{mldsaEd25519Name, mldsaEd25519NameExp} {
		key := appendString(appendString(nil, []byte(name)), make([]byte, mldsa44PublicKeySize+ed25519KeySize))
		sig := appendString(appendString(nil, []byte(name)), make([]byte, mldsa44SignatureSize+ed25519SigSize))
		f.Add(key, sig, []byte("h"))
	}
	f.Fuzz(func(t *testing.T, key, sig, h []byte) {
		if _, res, _ := verifyHostSignature(key, sig, h); res == sigVerified {
			t.Fatal("fuzzed signature verified")
		}
	})
}

func FuzzKnownHosts(f *testing.F) {
	f.Add("host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n", "host")
	f.Add("@revoked * ssh-rsa AAAA\n|1|AAAA|BBBB ssh-ed25519 AAAA\n", "[h]:2222")
	f.Add("!*,*a*?b ssh-ed25519 AAAA\n", "xaxb")
	f.Fuzz(func(t *testing.T, file, name string) {
		k, err := ParseKnownHosts(strings.NewReader(file), "fuzz")
		if err != nil {
			return
		}
		_ = knownHostsResult(k, []string{name}, "ssh-ed25519", []byte(name), check.EvidenceHandshake)
		_ = globMatch(name, file)
	})
}
