package rawtls

import (
	"crypto/mldsa"
	"fmt"
)

// verifyMLDSA checks a pure ML-DSA CertificateVerify signature (empty
// context, draft-ietf-tls-mldsa) with crypto/mldsa (Go 1.27).
func verifyMLDSA(pub any, scheme uint16, content, sig []byte) error {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("the scheme is %s but the leaf key is %T", SigName(scheme), pub)
	}
	want := map[uint16]mldsa.Parameters{SigMLDSA44: mldsa.MLDSA44(), SigMLDSA65: mldsa.MLDSA65(), SigMLDSA87: mldsa.MLDSA87()}[scheme]
	if k.Parameters().String() != want.String() {
		return fmt.Errorf("the scheme is %s but the leaf key is %s", SigName(scheme), k.Parameters())
	}
	if err := mldsa.Verify(k, content, sig, nil); err != nil {
		return fmt.Errorf("%s signature does not verify: %w", SigName(scheme), err)
	}
	return nil
}
