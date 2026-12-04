//go:build !go1.27

package rawtls

// MLDSAVerifier is true when this build can verify ML-DSA signatures.
const MLDSAVerifier = false

// verifyMLDSA: Go before 1.27 has no ML-DSA verifier, so the signature is
// reported as not verified, never as failed.
func verifyMLDSA(any, uint16, []byte, []byte) error { return errNoVerifier }
