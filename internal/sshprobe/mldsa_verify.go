package sshprobe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
)

func verifyComposite(mlPK, edPK, mPrime, mlSig, edSig []byte) error {
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), mlPK)
	if err != nil {
		return fmt.Errorf("ML-DSA-44 public key: %w", err)
	}
	if err := mldsa.Verify(pub, mPrime, mlSig, &mldsa.Options{Context: compositeLabel}); err != nil {
		return fmt.Errorf("the ML-DSA-44 part does not verify: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(edPK), mPrime, edSig) {
		return errors.New("the Ed25519 part does not verify")
	}
	return nil
}

// verifyMLDSAP384 checks an ssh-mldsa87-p384 signature over msg: pk is the
// key data (ML-DSA-87 key, then the P-384 point as a string), sig the
// signature data (ML-DSA-87 signature, then r and s). Both halves must
// verify.
func verifyMLDSAP384(pk, msg, sig []byte) error {
	if len(pk) <= mldsa87PublicKeySize {
		return errors.New("ML-DSA-87/P-384 public key is too short")
	}
	kr := wire{b: pk[mldsa87PublicKeySize:]}
	q := kr.string()
	if !kr.done() {
		return errors.New("ML-DSA-87/P-384 public key: the P-384 point is malformed")
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), q)
	if err != nil {
		return fmt.Errorf("ML-DSA-87/P-384 public key: %w", err)
	}
	if len(sig) <= mldsa87SignatureSize {
		return errors.New("ML-DSA-87/P-384 signature is too short")
	}
	sr := wire{b: sig[mldsa87SignatureSize:]}
	r, s := sr.mpint(), sr.mpint()
	if !sr.done() || r == nil || s == nil {
		return errors.New("ML-DSA-87/P-384 signature: the ECDSA part is malformed")
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk[:mldsa87PublicKeySize])
	if err != nil {
		return fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	mPrime := compositeMessageFor(compositeLabelP384, msg)
	if err := mldsa.Verify(pub, mPrime, sig[:mldsa87SignatureSize], &mldsa.Options{Context: compositeLabelP384}); err != nil {
		return fmt.Errorf("the ML-DSA-87 part does not verify: %w", err)
	}
	d := sha512.Sum384(mPrime)
	if !ecdsa.Verify(ec, d[:], r, s) {
		return errors.New("the ECDSA P-384 part does not verify")
	}
	return nil
}
