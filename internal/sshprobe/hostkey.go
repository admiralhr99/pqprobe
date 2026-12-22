package sshprobe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// verifiableHostKeyAlgs are the host-key signature algorithms pqprobe checks,
// in the order it offers them: the server signs the exchange hash with the
// first of these it has a key for. The post-quantum composites come first,
// so a server that has one proves it; ML-DSA-87/P-384 leads, as the CNSA 2.0
// choice.
var verifiableHostKeyAlgs = []string{
	mldsaP384Name,
	mldsaEd25519Name, mldsaEd25519NameExp,
	"ssh-ed25519",
	"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"rsa-sha2-512", "rsa-sha2-256",
}

// offerHostKeyAlgs picks the host-key algorithms to put in pqprobe's KEXINIT:
// the verifiable ones the server lists. When none overlap it offers the
// server's first algorithm so the exchange can still run; the signature then
// goes unchecked and the caller reports the weaker evidence.
func offerHostKeyAlgs(server []string) (offer []string, verifiable bool) {
	have := make(map[string]bool, len(server))
	for _, s := range server {
		have[s] = true
	}
	for _, a := range verifiableHostKeyAlgs {
		if have[a] {
			offer = append(offer, a)
		}
	}
	if len(offer) > 0 {
		return offer, true
	}
	if len(server) > 0 {
		return server[:1], false
	}
	return verifiableHostKeyAlgs, false
}

// sigCheck is the result of checking a host-key signature.
type sigCheck int

const (
	sigVerified    sigCheck = iota // the signature is valid for the exchange hash
	sigUnsupported                 // a key or signature type pqprobe does not verify
	sigInvalid                     // malformed, or the signature does not match
)

// hostKeyInfo describes the key that signed the exchange.
type hostKeyInfo struct {
	Type string // key type from the host key blob, e.g. ssh-ed25519
	Alg  string // signature algorithm named in the signature blob
}

func ecdsaParams(keyType string) (elliptic.Curve, string, func() hash.Hash, bool) {
	switch keyType {
	case "ecdsa-sha2-nistp256":
		return elliptic.P256(), "nistp256", sha256.New, true
	case "ecdsa-sha2-nistp384":
		return elliptic.P384(), "nistp384", sha512.New384, true
	case "ecdsa-sha2-nistp521":
		return elliptic.P521(), "nistp521", sha512.New, true
	}
	return nil, "", nil, false
}

// verifyHostSignature checks sig (an SSH signature blob: string algorithm,
// string data) over h with the host key blob (RFC 4253 section 6.6, RFC 5656
// section 3.1, RFC 8709, RFC 8332). h is the raw exchange hash; each
// algorithm applies its own hash to it, as OpenSSH does.
func verifyHostSignature(hostKey, sig, h []byte) (hostKeyInfo, sigCheck, error) {
	kr := wire{b: hostKey}
	keyType := string(kr.string())
	sr := wire{b: sig}
	sigAlg := string(sr.string())
	sigData := sr.string()
	info := hostKeyInfo{Type: cleanText(keyType), Alg: cleanText(sigAlg)}
	if kr.err != nil {
		return info, sigInvalid, errors.New("host key blob is malformed")
	}
	if !sr.done() {
		return info, sigInvalid, errors.New("signature blob is malformed")
	}

	switch {
	case isMLDSAHostKey(keyType):
		pk := kr.string()
		if !kr.done() || len(pk) != mldsa44PublicKeySize+ed25519KeySize {
			return info, sigInvalid, errors.New(keyType + " host key blob is malformed")
		}
		if sigAlg != keyType {
			return info, sigInvalid, fmt.Errorf("signature is %q, not a %s signature", info.Alg, keyType)
		}
		if err := verifyMLDSAEd25519(pk, h, sigData); err != nil {
			return info, sigInvalid, fmt.Errorf("%s signature over the exchange hash: %w", keyType, err)
		}
		return info, sigVerified, nil

	case keyType == mldsaP384Name:
		pk := kr.string()
		if !kr.done() || len(pk) <= mldsa87PublicKeySize {
			return info, sigInvalid, errors.New(keyType + " host key blob is malformed")
		}
		if sigAlg != keyType {
			return info, sigInvalid, fmt.Errorf("signature is %q, not a %s signature", info.Alg, keyType)
		}
		if err := verifyMLDSAP384(pk, h, sigData); err != nil {
			return info, sigInvalid, fmt.Errorf("%s signature over the exchange hash: %w", keyType, err)
		}
		return info, sigVerified, nil

	case keyType == "ssh-ed25519":
		pk := kr.string()
		if !kr.done() || len(pk) != ed25519.PublicKeySize {
			return info, sigInvalid, errors.New("ssh-ed25519 host key blob is malformed")
		}
		if sigAlg != "ssh-ed25519" || len(sigData) != ed25519.SignatureSize {
			return info, sigInvalid, fmt.Errorf("signature is %q (%d bytes), not an ssh-ed25519 signature", info.Alg, len(sigData))
		}
		if !ed25519.Verify(ed25519.PublicKey(pk), h, sigData) {
			return info, sigInvalid, errors.New("ssh-ed25519 signature does not match the exchange hash")
		}
		return info, sigVerified, nil

	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		curve, curveName, newHash, ok := ecdsaParams(keyType)
		if !ok {
			return info, sigUnsupported, nil
		}
		name, q := kr.string(), kr.string()
		if !kr.done() || string(name) != curveName {
			return info, sigInvalid, errors.New("ECDSA host key blob is malformed")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, q)
		if err != nil {
			return info, sigInvalid, fmt.Errorf("ECDSA host key: %w", err)
		}
		dr := wire{b: sigData}
		r, s := dr.mpint(), dr.mpint()
		if !dr.done() || sigAlg != keyType {
			return info, sigInvalid, fmt.Errorf("signature is %q, not an %s signature", info.Alg, keyType)
		}
		d := newHash()
		d.Write(h)
		if !ecdsa.Verify(pub, d.Sum(nil), r, s) {
			return info, sigInvalid, errors.New(keyType + " signature does not match the exchange hash")
		}
		return info, sigVerified, nil

	case keyType == "ssh-rsa":
		e, n := kr.mpint(), kr.mpint()
		if !kr.done() || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return info, sigInvalid, errors.New("ssh-rsa host key blob is malformed")
		}
		var id crypto.Hash
		var newHash func() hash.Hash
		switch sigAlg {
		case "rsa-sha2-256":
			id, newHash = crypto.SHA256, sha256.New
		case "rsa-sha2-512":
			id, newHash = crypto.SHA512, sha512.New
		default:
			// ssh-rsa signatures use SHA-1; pqprobe never offers them and does not verify them.
			return info, sigUnsupported, nil
		}
		d := newHash()
		d.Write(h)
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		if err := rsa.VerifyPKCS1v15(pub, id, d.Sum(nil), sigData); err != nil {
			return info, sigInvalid, fmt.Errorf("%s signature does not match the exchange hash: %w", sigAlg, err)
		}
		return info, sigVerified, nil
	}
	return info, sigUnsupported, nil
}
