package sshprobe

import (
	"bytes"
	"testing"
)

func TestSNTRUP761Recip(t *testing.T) {
	// Verify R/3 inversion: g * g^{-1} == 1 in Z_3[x]/(x^p - x - 1).
	var g, v [sntrup761P]int8
	for {
		var err error
		g, err = sntrup761SmallRandom()
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		if v, ok = r3Recip(&g); ok {
			break
		}
	}
	prod := r3Mult(&g, &v)
	if prod[0] != 1 {
		t.Fatalf("r3Mult(g, g^-1)[0] = %d, want 1", prod[0])
	}
	for i := 1; i < sntrup761P; i++ {
		if prod[i] != 0 {
			t.Fatalf("r3Mult(g, g^-1)[%d] = %d, want 0", i, prod[i])
		}
	}

	// Verify R/q inversion of 3*f: (3*f) * (3*f)^{-1} == 1 in Z_q[x]/(x^p - x - 1).
	f, err := sntrup761ShortRandom()
	if err != nil {
		t.Fatal(err)
	}
	finv3, ok := rqRecip3(&f)
	if !ok {
		t.Fatal("rqRecip3 failed on short polynomial")
	}
	qprod := rqMultSmall(&finv3, &f)
	for i := 0; i < sntrup761P; i++ {
		got := fqFreeze(3 * int32(qprod[i]))
		want := int16(0)
		if i == 0 {
			want = 1
		}
		if got != want {
			t.Fatalf("(3*f * (3*f)^-1)[%d] = %d, want %d", i, got, want)
		}
	}
}

func TestSNTRUP761EncodeRoundTrip(t *testing.T) {
	k, err := generateSNTRUP761()
	if err != nil {
		t.Fatal(err)
	}
	if len(k.publicKey()) != sntrup761PublicKeySize {
		t.Fatalf("pk len %d, want %d", len(k.publicKey()), sntrup761PublicKeySize)
	}
	h := sntrup761RqDecode(k.pk[:])
	re := sntrup761RqEncode(&h)
	if !bytes.Equal(re[:], k.pk[:]) {
		t.Fatal("Rq encode/decode round-trip mismatch")
	}
	rounded := sntrup761Round(&h)
	rEnc := sntrup761RoundedEncode(&rounded)
	rDec := sntrup761RoundedDecode(rEnc[:])
	if rDec != rounded {
		t.Fatal("Rounded encode/decode round-trip mismatch")
	}
}

func TestSNTRUP761RoundTripAndImplicitRejection(t *testing.T) {
	for i := 0; i < 5; i++ {
		k, err := generateSNTRUP761()
		if err != nil {
			t.Fatal(err)
		}
		ct, ssEnc, err := sntrup761Encapsulate(k.publicKey())
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != sntrup761CiphertextSize || len(ssEnc) != sntrup761SharedKeySize {
			t.Fatalf("sizes ct=%d ss=%d", len(ct), len(ssEnc))
		}
		ssDec, err := k.decapsulate(ct)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ssEnc, ssDec) {
			t.Fatalf("iter %d: shared secret mismatch", i)
		}

		// Flip a bit in the ciphertext: decapsulate must implicitly reject
		// and return a deterministic 32-byte key different from ssEnc.
		bad := append([]byte(nil), ct...)
		bad[0] ^= 0x01
		ssBad1, err := k.decapsulate(bad)
		if err != nil {
			t.Fatal(err)
		}
		ssBad2, err := k.decapsulate(bad)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(ssBad1, ssEnc) {
			t.Fatal("tampered ciphertext produced the real shared secret")
		}
		if !bytes.Equal(ssBad1, ssBad2) {
			t.Fatal("implicit rejection must be deterministic")
		}
	}
}
