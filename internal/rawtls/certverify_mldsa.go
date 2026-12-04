//go:build go1.27

package rawtls

import (
	"crypto/mldsa"
	"fmt"
)

// MLDSAVerifier is true when this build can verify ML-DSA signatures.
const MLDSAVerifier = true

// verifyMLDSA checks a pure ML-DSA CertificateVerify signature (empty
// context, draft-ietf-tls-mldsa). crypto/mldsa and ML-DSA keys in
// crypto/x509 arrived in Go 1.27; older builds use certverify_nomldsa.go.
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
