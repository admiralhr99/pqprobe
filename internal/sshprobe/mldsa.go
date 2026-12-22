package sshprobe

import (
	"crypto/sha512"
	"errors"
	"strings"
)

// OpenSSH's post-quantum host key: a composite of ML-DSA-44 and Ed25519
// (draft-miller-sshm-mldsa44-ed25519-composite-sigs-00, built on
// draft-ietf-lamps-pq-composite-sigs). OpenSSH 10.4 and 10.5 name it
// ssh-mldsa44-ed25519@openssh.com, 10.6 and later ssh-mldsa44-ed25519; the
// key and signature layout is the same under both names (ssh-mldsa-eddsa.c
// at V_10_5_P1 and on master).
const (
	mldsaEd25519Name    = "ssh-mldsa44-ed25519"
	mldsaEd25519NameExp = "ssh-mldsa44-ed25519@openssh.com"

	mldsa44PublicKeySize = 1312
	mldsa44SignatureSize = 2420
	ed25519KeySize       = 32
	ed25519SigSize       = 64

	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

// OpenSSH's ML-DSA-87/ECDSA P-384 composite (ssh-mldsa-ecdsa.c, in the
// development tree since 2026-12-05; no release has it yet). The key data is
// the ML-DSA-87 public key followed by the P-384 point as an SSH string; the
// signature is the ML-DSA-87 signature followed by r and s as mpints. Both
// halves sign M' built with this label, and the ECDSA half hashes M' with
// SHA-384.
const (
	mldsaP384Name        = "ssh-mldsa87-p384"
	mldsa87PublicKeySize = 2592
	mldsa87SignatureSize = 4627
	compositeLabelP384   = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
)

func isMLDSAHostKey(name string) bool {
	return name == mldsaEd25519Name || name == mldsaEd25519NameExp
}

// compositeMessage is M' of the ML-DSA-44/Ed25519 composite.
func compositeMessage(msg []byte) []byte { return compositeMessageFor(compositeLabel, msg) }

// compositeMessageFor is M' of the composite scheme for an empty context:
// prefix || label || len(ctx)=0 || SHA-512(message). Both component
// signatures are made over M'; the ML-DSA one also carries the label as its
// context string.
func compositeMessageFor(label string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	var b strings.Builder
	b.WriteString(compositePrefix)
	b.WriteString(label)
	b.WriteByte(0)
	b.Write(h[:])
	return []byte(b.String())
}

// verifyMLDSAEd25519 checks a composite signature: the public key is the
// ML-DSA-44 key followed by the Ed25519 key, the signature the ML-DSA-44
// signature followed by the Ed25519 one, and both must verify.
func verifyMLDSAEd25519(pk, msg, sig []byte) error {
	if len(pk) != mldsa44PublicKeySize+ed25519KeySize {
		return errors.New("ML-DSA-44/Ed25519 public key has the wrong length")
	}
	if len(sig) != mldsa44SignatureSize+ed25519SigSize {
		return errors.New("ML-DSA-44/Ed25519 signature has the wrong length")
	}
	return verifyComposite(pk[:mldsa44PublicKeySize], pk[mldsa44PublicKeySize:],
		compositeMessage(msg), sig[:mldsa44SignatureSize], sig[mldsa44SignatureSize:])
}
