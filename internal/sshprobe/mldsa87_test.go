package sshprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// mldsaP384Key is an ssh-mldsa87-p384 key made with Go's ML-DSA-87 and ECDSA,
// in OpenSSH's layout (ssh-mldsa-ecdsa.c).
type mldsaP384Key struct {
	ml *mldsa.PrivateKey
	ec *ecdsa.PrivateKey
}

func newMLDSAP384Key(t *testing.T) mldsaP384Key {
	t.Helper()
	ml, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return mldsaP384Key{ml, ec}
}

// data is the key data: the ML-DSA-87 key, then the P-384 point as a string.
func (k mldsaP384Key) data(t *testing.T) []byte {
	t.Helper()
	q, err := k.ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{}, k.ml.PublicKey().Bytes()...), ss(q)...)
}

// sign returns the signature data over msg: the ML-DSA-87 signature, then r
// and s. ctx is the ML-DSA context; OpenSSH uses the composite label.
func (k mldsaP384Key) sign(t *testing.T, msg []byte, ctx string) []byte {
	t.Helper()
	mPrime := compositeMessageFor(compositeLabelP384, msg)
	mlSig, err := k.ml.Sign(rand.Reader, mPrime, &mldsa.Options{Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	d := sha512.Sum384(mPrime)
	r, s, err := ecdsa.Sign(rand.Reader, k.ec, d[:])
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{}, mlSig...)
	out = appendMpint(out, r.Bytes())
	return appendMpint(out, s.Bytes())
}

// A composite signature in OpenSSH's layout verifies, and each way of
// breaking it fails.
func TestVerifyMLDSAP384(t *testing.T) {
	k := newMLDSAP384Key(t)
	pk, msg := k.data(t), []byte("exchange hash")
	sig := k.sign(t, msg, compositeLabelP384)
	if err := verifyMLDSAP384(pk, msg, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyMLDSAP384(pk, []byte("other hash"), sig); err == nil {
		t.Error("signature over another message accepted")
	}
	badEC := append([]byte{}, sig...)
	badEC[len(badEC)-1] ^= 1
	if err := verifyMLDSAP384(pk, msg, badEC); err == nil {
		t.Error("broken ECDSA half accepted")
	}
	badML := append([]byte{}, sig...)
	badML[10] ^= 1
	if err := verifyMLDSAP384(pk, msg, badML); err == nil {
		t.Error("broken ML-DSA half accepted")
	}
	if err := verifyMLDSAP384(pk, msg, k.sign(t, msg, "")); err == nil {
		t.Error("ML-DSA half without the composite context accepted")
	}
	if err := verifyMLDSAP384(pk[:mldsa87PublicKeySize], msg, sig); err == nil {
		t.Error("key without the P-384 point accepted")
	}
	if err := verifyMLDSAP384(append(append([]byte{}, pk...), 0), msg, sig); err == nil {
		t.Error("trailing byte after the point accepted")
	}
	if err := verifyMLDSAP384(pk, msg, sig[:mldsa87SignatureSize]); err == nil {
		t.Error("signature without r and s accepted")
	}
}

// Through verifyHostSignature, as the confirming exchange calls it.
func TestVerifyHostSignatureMLDSAP384(t *testing.T) {
	k := newMLDSAP384Key(t)
	h := []byte("exchange hash")
	blob := append(ss([]byte(mldsaP384Name)), ss(k.data(t))...)
	sig := append(ss([]byte(mldsaP384Name)), ss(k.sign(t, h, compositeLabelP384))...)
	info, res, err := verifyHostSignature(blob, sig, h)
	if res != sigVerified || err != nil || info.Type != mldsaP384Name || info.Alg != mldsaP384Name {
		t.Fatalf("%+v %v %v", info, res, err)
	}
	wrongAlg := append(ss([]byte("ecdsa-sha2-nistp384")), ss(k.sign(t, h, compositeLabelP384))...)
	if _, res, err := verifyHostSignature(blob, wrongAlg, h); res != sigInvalid || err == nil {
		t.Fatalf("a signature under another name: %v %v", res, err)
	}
	if offer, ok := offerHostKeyAlgs([]string{"ssh-ed25519", mldsaEd25519Name, mldsaP384Name}); !ok || offer[0] != mldsaP384Name {
		t.Fatalf("offer %v", offer)
	}
	if !IsPQHostKey(mldsaP384Name) {
		t.Fatal("ssh-mldsa87-p384 is not classified as a post-quantum host key")
	}
}

// oracleMLDSAP384 runs against an OpenSSH built from the development tree
// (PQPROBE_SSHD and PQPROBE_SSHKEYGEN): an ssh-mldsa87-p384 host key made by
// ssh-keygen. Releases up to 10.6p2 cannot make the key, so it is a subtest
// of TestOracleMLDSAHostKey and skips there.
func oracleMLDSAP384(t *testing.T, sshd, keygen string) {
	key := filepath.Join(t.TempDir(), "ssh_host_mldsa87_p384_key")
	if out, err := exec.Command(keygen, "-q", "-t", "mldsa87-p384", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("this ssh-keygen cannot make ssh-mldsa87-p384 keys: %v %s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if keyType := strings.Fields(string(pub))[0]; keyType != mldsaP384Name {
		t.Fatalf("ssh-keygen made %q", keyType)
	}
	port, why := startSSHDWith(t, sshd, []string{key}, "mlkem768x25519-sha256,curve25519-sha256", "HostKeyAlgorithms "+mldsaP384Name+"\n")
	if why != "" {
		t.Skip(why)
	}
	ex := runExchange(context.Background(), oracleOpts(port), hybridMethods[0], nil)
	if ex.outcome != OutcomeVerified || ex.hostKey.Type != mldsaP384Name || ex.hostKey.Alg != mldsaP384Name {
		t.Fatalf("outcome %s, host key %+v, detail %q raw %q", ex.outcome, ex.hostKey, ex.detail, ex.raw)
	}
	rep := Probe(context.Background(), oracleOpts(port))
	if r := rep.Find("SSH-HOSTKEY-PQ"); r == nil || r.Status == check.Info || r.Evidence != check.EvidenceHandshake {
		t.Fatalf("PQ host key not reported as verified: %+v", r)
	}
	if rep.Auth != check.AuthPQ {
		t.Fatalf("auth %s", rep.Auth)
	}
}
