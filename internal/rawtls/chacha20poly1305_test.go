package rawtls

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 8439 section 2.8.2 AEAD_CHACHA20_POLY1305 test vector.
func TestChaCha20Poly1305RFC8439(t *testing.T) {
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := mustHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex("070000004041424344454647")
	aad := mustHex("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := mustHex(
		"d31a8d34648e60db7b86afbc53ef7ec2" +
			"a4aded51296e08fea9e2b5a736ee62d6" +
			"3dbea45e8ca9671282fafb69da92728b" +
			"1a71de0a9e060b2905d6a5b67ecd3b36" +
			"92ddbd7f2d778b8c9803aee328091b58" +
			"fab324e4fad675945585808b4831d7bc" +
			"3ff4def08e4b7a9de576d26586cec64b" +
			"6116",
	)
	wantTag := mustHex("1ae10b594f09e26a7e902ecbd0600691")

	aead, err := newChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, nonce, pt, aad)
	want := append(append([]byte(nil), wantCT...), wantTag...)
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal mismatch:\n got %x\nwant %x", got, want)
	}
	opened, err := aead.Open(nil, nonce, got, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(opened, pt) {
		t.Fatalf("Open plaintext mismatch: %q", opened)
	}
	// Flipping a bit in ciphertext or AAD must fail authentication.
	bad := append([]byte(nil), got...)
	bad[len(bad)-1] ^= 0x01
	if _, err := aead.Open(nil, nonce, bad, aad); err == nil {
		t.Fatal("tampered tag accepted")
	}
	badAAD := append([]byte(nil), aad...)
	badAAD[0] ^= 0x80
	if _, err := aead.Open(nil, nonce, got, badAAD); err == nil {
		t.Fatal("tampered AAD accepted")
	}
}

func TestRecCipherChaCha20Poly1305(t *testing.T) {
	sp, ok := suiteFor(SuiteChaCha20Poly1305SHA256)
	if !ok {
		t.Fatal("SuiteChaCha20Poly1305SHA256 missing from suiteFor")
	}
	secret := bytes.Repeat([]byte{0x42}, 32)
	enc, err := newRecCipher(sp, secret)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := newRecCipher(sp, secret)
	if err != nil {
		t.Fatal(err)
	}
	inner := []byte("hello tls 1.3 chacha\x16")
	rec := enc.seal(inner)
	pt, err := dec.open(rec[:5], rec[5:])
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(pt, inner) {
		t.Fatalf("got %q want %q", pt, inner)
	}
}
