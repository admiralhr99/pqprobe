//go:build go1.27

package sshprobe

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"testing"
)

// A composite signature made with Go's own ML-DSA-44 and Ed25519 verifies,
// and each way of breaking it fails: the other half, the ML-DSA context, the
// message.
func TestVerifyMLDSAEd25519(t *testing.T) {
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	pk := append(append([]byte{}, ml.PublicKey().Bytes()...), edPub...)
	msg := []byte("exchange hash")
	mPrime := compositeMessage(msg)
	mlSig, err := ml.Sign(rand.Reader, mPrime, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		t.Fatal(err)
	}
	sig := append(append([]byte{}, mlSig...), ed25519.Sign(edPriv, mPrime)...)
	if err := verifyMLDSAEd25519(pk, msg, sig); err != nil {
		t.Fatalf("valid composite signature rejected: %v", err)
	}

	if err := verifyMLDSAEd25519(pk, []byte("other hash"), sig); err == nil {
		t.Error("signature over another message accepted")
	}
	badEd := append([]byte{}, sig...)
	badEd[len(badEd)-1] ^= 1
	if err := verifyMLDSAEd25519(pk, msg, badEd); err == nil {
		t.Error("broken Ed25519 half accepted")
	}
	noCtx, _ := ml.Sign(rand.Reader, mPrime, nil) // ML-DSA half without the label as context
	wrongCtx := append(append([]byte{}, noCtx...), sig[mldsa44SignatureSize:]...)
	if err := verifyMLDSAEd25519(pk, msg, wrongCtx); err == nil {
		t.Error("ML-DSA half without the composite context accepted")
	}
}
