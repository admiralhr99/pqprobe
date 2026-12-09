package rawtls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
)

// Outcomes of checking the server's CertificateVerify signature.
const (
	SigCheckVerified    = "verified"     // the signature over the transcript verified with the leaf's key
	SigCheckFailed      = "failed"       // it did not: the server does not hold the leaf's private key, or the transcripts differ
	SigCheckUnsupported = "not-verified" // pqprobe has no verifier for this key or scheme in this build
)

// errNoVerifier marks a key or scheme this build cannot verify.
var errNoVerifier = errors.New("no verifier for this key or scheme in this build")

// certVerifyContent is what a TLS 1.3 server signs in CertificateVerify
// (RFC 8446 section 4.4.3): 64 spaces, the context string, a zero byte and
// the transcript hash through the Certificate message.
func certVerifyContent(h func() hash.Hash, transcript []byte) []byte {
	var b bytes.Buffer
	b.Write(bytes.Repeat([]byte{0x20}, 64))
	b.WriteString("TLS 1.3, server CertificateVerify")
	b.WriteByte(0)
	b.Write(hashOf(h, transcript))
	return b.Bytes()
}

// checkCertVerify verifies sig (scheme) over the transcript with the leaf
// certificate's public key. It returns one of the SigCheck values and, when
// the check did not verify, why.
func checkCertVerify(leaf []byte, scheme uint16, sig []byte, h func() hash.Hash, transcript []byte) (string, string) {
	if len(leaf) == 0 {
		return SigCheckUnsupported, "no certificate was sent"
	}
	cert, err := x509.ParseCertificate(leaf)
	if err != nil {
		return SigCheckUnsupported, "the leaf certificate could not be parsed: " + err.Error()
	}
	err = verifySig(cert.PublicKey, scheme, certVerifyContent(h, transcript), sig)
	switch {
	case err == nil:
		return SigCheckVerified, ""
	case errors.Is(err, errNoVerifier):
		return SigCheckUnsupported, fmt.Sprintf("%s with a %T key: %v", SigName(scheme), cert.PublicKey, err)
	default:
		return SigCheckFailed, err.Error()
	}
}

// verifySig checks one TLS 1.3 signature. RSA PKCS#1 v1.5 is not allowed in
// a TLS 1.3 CertificateVerify and is reported as a failure.
func verifySig(pub any, scheme uint16, content, sig []byte) error {
	digest := func(newHash func() hash.Hash) []byte {
		d := newHash()
		d.Write(content)
		return d.Sum(nil)
	}
	switch scheme {
	case SigEd25519:
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("the scheme is ed25519 but the leaf key is %T", pub)
		}
		if !ed25519.Verify(k, content, sig) {
			return errors.New("ed25519 signature does not verify")
		}
		return nil
	case SigECDSAP256SHA256, SigECDSAP384SHA384, SigECDSAP521SHA512:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("the scheme is %s but the leaf key is %T", SigName(scheme), pub)
		}
		wantCurve := map[uint16]elliptic.Curve{SigECDSAP256SHA256: elliptic.P256(), SigECDSAP384SHA384: elliptic.P384(), SigECDSAP521SHA512: elliptic.P521()}[scheme]
		if k.Curve != wantCurve {
			return fmt.Errorf("the scheme is %s but the leaf key uses %s", SigName(scheme), k.Curve.Params().Name)
		}
		h := map[uint16]func() hash.Hash{SigECDSAP256SHA256: sha256.New, SigECDSAP384SHA384: sha512.New384, SigECDSAP521SHA512: sha512.New}[scheme]
		if !ecdsa.VerifyASN1(k, digest(h), sig) {
			return errors.New(SigName(scheme) + " signature does not verify")
		}
		return nil
	case SigRSAPSSRSAESHA256, SigRSAPSSRSAESHA384, SigRSAPSSRSAESHA512:
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("the scheme is %s but the leaf key is %T", SigName(scheme), pub)
		}
		id, h := crypto.SHA256, sha256.New
		switch scheme {
		case SigRSAPSSRSAESHA384:
			id, h = crypto.SHA384, sha512.New384
		case SigRSAPSSRSAESHA512:
			id, h = crypto.SHA512, sha512.New
		}
		if err := rsa.VerifyPSS(k, id, digest(h), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
			return fmt.Errorf("%s signature does not verify: %w", SigName(scheme), err)
		}
		return nil
	case SigRSAPKCS1SHA256, SigRSAPKCS1SHA384, SigRSAPKCS1SHA512:
		return errors.New(SigName(scheme) + " is not allowed in a TLS 1.3 CertificateVerify")
	case SigMLDSA44, SigMLDSA65, SigMLDSA87:
		return verifyMLDSA(pub, scheme, content, sig)
	}
	return errNoVerifier
}
