//go:build go1.27

package sshprobe

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
)

// mldsaHostKeys is true when this build verifies ML-DSA host keys.
const mldsaHostKeys = true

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
