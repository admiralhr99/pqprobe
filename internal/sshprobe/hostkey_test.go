package sshprobe

import (
	"crypto/elliptic"
	"crypto/rand"
	"reflect"
	"testing"
)

func TestOfferHostKeyAlgs(t *testing.T) {
	for name, c := range map[string]struct {
		server     []string
		offer      []string
		verifiable bool
	}{
		"verifiable subset in pqprobe order": {
			[]string{"rsa-sha2-256", "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"},
			[]string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256"}, true},
		"cert algorithms are not verifiable": {
			[]string{"ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com"},
			[]string{"ssh-ed25519-cert-v01@openssh.com"}, false},
		"empty server list": {nil, verifiableHostKeyAlgs, false},
	} {
		offer, ok := offerHostKeyAlgs(c.server)
		if !reflect.DeepEqual(offer, c.offer) || ok != c.verifiable {
			t.Errorf("%s: got %v %v", name, offer, ok)
		}
	}
}

func TestVerifyHostSignature(t *testing.T) {
	h := make([]byte, 32)
	_, _ = rand.Read(h)
	other := make([]byte, 32)
	_, _ = rand.Read(other)

	keys := map[string]*testHostKey{
		"ed25519":      newEd25519HostKey(t),
		"ecdsa-p256":   newECDSAHostKey(t, elliptic.P256(), "nistp256"),
		"ecdsa-p384":   newECDSAHostKey(t, elliptic.P384(), "nistp384"),
		"ecdsa-p521":   newECDSAHostKey(t, elliptic.P521(), "nistp521"),
		"rsa-sha2-256": newRSAHostKey(t, "rsa-sha2-256"),
		"rsa-sha2-512": newRSAHostKey(t, "rsa-sha2-512"),
	}
	for name, k := range keys {
		t.Run(name, func(t *testing.T) {
			sig := k.sign(k.algs[0], h)
			info, res, err := verifyHostSignature(k.blob, sig, h)
			if res != sigVerified || err != nil || info.Alg != k.algs[0] {
				t.Fatalf("valid signature: %v %v %+v", res, err, info)
			}
			if _, res, err := verifyHostSignature(k.blob, sig, other); res != sigInvalid || err == nil {
				t.Fatalf("a signature over a different hash must fail: %v %v", res, err)
			}
			bad := append([]byte(nil), sig...)
			bad[len(bad)-1] ^= 0x80
			if _, res, _ := verifyHostSignature(k.blob, bad, h); res != sigInvalid {
				t.Fatalf("a flipped bit must fail: %v", res)
			}
			if _, res, _ := verifyHostSignature(k.blob, sig[:len(sig)-3], h); res != sigInvalid {
				t.Fatalf("a truncated signature must be invalid: %v", res)
			}
			if _, res, _ := verifyHostSignature(k.blob[:len(k.blob)-2], sig, h); res != sigInvalid {
				t.Fatalf("a truncated host key must be invalid: %v", res)
			}
		})
	}

	t.Run("signature algorithm must match the key", func(t *testing.T) {
		ed, p256 := keys["ed25519"], keys["ecdsa-p256"]
		if _, res, _ := verifyHostSignature(ed.blob, p256.sign("", h), h); res != sigInvalid {
			t.Fatalf("ed25519 key with an ECDSA signature: %v", res)
		}
		rsaKey := keys["rsa-sha2-256"]
		if _, res, _ := verifyHostSignature(rsaKey.blob, keys["rsa-sha2-512"].sign("rsa-sha2-512", h), h); res != sigInvalid {
			t.Fatalf("RSA key with another key's signature: %v", res)
		}
	})
	t.Run("sha-1 rsa and unknown key types are unsupported, not invalid", func(t *testing.T) {
		rsaKey := keys["rsa-sha2-256"]
		sig := append(ss([]byte("ssh-rsa")), ss(make([]byte, 256))...)
		if info, res, _ := verifyHostSignature(rsaKey.blob, sig, h); res != sigUnsupported || info.Alg != "ssh-rsa" {
			t.Fatalf("%v %+v", res, info)
		}
		u := newUnverifiableHostKey("sk-ssh-ed25519@openssh.com")
		if info, res, _ := verifyHostSignature(u.blob, u.sign("", h), h); res != sigUnsupported || info.Type != "sk-ssh-ed25519@openssh.com" {
			t.Fatalf("%v %+v", res, info)
		}
	})
	t.Run("hostile names are cleaned", func(t *testing.T) {
		blob := append(ss([]byte("evil\x1b[2J")), ss([]byte("x"))...)
		sig := append(ss([]byte("alg\x07")), ss([]byte("y"))...)
		info, res, _ := verifyHostSignature(blob, sig, h)
		if res != sigUnsupported || info.Type != "evil?[2J" || info.Alg != "alg?" {
			t.Fatalf("%v %+v", res, info)
		}
	})
	t.Run("garbage blobs", func(t *testing.T) {
		for _, c := range [][2][]byte{{nil, nil}, {{0, 0, 0, 9}, {0, 0, 0, 0}}, {ss([]byte("ssh-ed25519")), nil}} {
			if _, res, err := verifyHostSignature(c[0], c[1], h); res != sigInvalid || err == nil {
				t.Errorf("%x %x: %v %v", c[0], c[1], res, err)
			}
		}
	})
}

// A fake key under an ML-DSA name has the wrong length, so it is malformed in
// every build (the lengths are checked before the verifier is needed).
func TestVerifyHostSignatureMalformedMLDSA(t *testing.T) {
	h := []byte("exchange hash")
	for _, name := range []string{mldsaEd25519Name, mldsaEd25519NameExp} {
		u := newUnverifiableHostKey(name)
		_, res, err := verifyHostSignature(u.blob, u.sign("", h), h)
		if res != sigInvalid || err == nil {
			t.Fatalf("%s: %v %v", name, res, err)
		}
	}
	if offer, ok := offerHostKeyAlgs([]string{"ssh-ed25519", mldsaEd25519NameExp}); ok != true || (mldsaHostKeys && offer[0] != mldsaEd25519NameExp) {
		t.Fatalf("%v %v", offer, ok)
	}
}
