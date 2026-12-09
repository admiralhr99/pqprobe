package rawtls

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests use a local OpenSSL (3.5 or newer: ML-KEM and ML-DSA) as an
// independent server, so the key schedule, the share layouts and the HRR
// transcript are checked against code this package did not write. They run only
// when PQPROBE_OPENSSL names the binary, e.g.
//
//	PQPROBE_OPENSSL=/opt/homebrew/bin/openssl go test ./internal/rawtls/

func opensslBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("PQPROBE_OPENSSL")
	if bin == "" {
		t.Skip("PQPROBE_OPENSSL is not set")
	}
	return bin
}

func opensslRun(t *testing.T, bin string, args ...string) error {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		t.Logf("openssl %v: %v\n%s", args, err, out)
	}
	return err
}

type opensslCerts struct {
	ecCert, ecKey   string
	dsaCert, dsaKey string
	hasDSA          bool
}

func makeCerts(t *testing.T, bin string) opensslCerts {
	t.Helper()
	dir := t.TempDir()
	c := opensslCerts{
		ecCert: filepath.Join(dir, "ec.pem"), ecKey: filepath.Join(dir, "ec.key"),
		dsaCert: filepath.Join(dir, "dsa.pem"), dsaKey: filepath.Join(dir, "dsa.key"),
	}
	if err := opensslRun(t, bin, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
		"-nodes", "-keyout", c.ecKey, "-out", c.ecCert, "-subj", "/CN=localhost", "-days", "2"); err != nil {
		t.Fatal("cannot create an EC certificate")
	}
	c.hasDSA = opensslRun(t, bin, "req", "-x509", "-newkey", "ml-dsa-65",
		"-nodes", "-keyout", c.dsaKey, "-out", c.dsaCert, "-subj", "/CN=localhost", "-days", "2") == nil
	return c
}

func startOpenSSL(t *testing.T, bin string, args ...string) string {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	cmd := exec.Command(bin, append([]string{"s_server", "-accept", addr, "-www", "-quiet", "-tls1_3"}, args...)...)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return addr
		}
	}
	t.Fatalf("s_server did not start: %s", log.String())
	return ""
}

func TestOpenSSLKeyExchange(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	for _, tc := range []struct {
		group  uint16
		server string
	}{
		{GroupMLKEM768, "MLKEM768"},
		{GroupMLKEM1024, "MLKEM1024"},
		{GroupX25519MLKEM768, "X25519MLKEM768"},
		{GroupSecp256r1MLKEM768, "SecP256r1MLKEM768"},
		{GroupSecp384r1MLKEM1024, "SecP384r1MLKEM1024"},
		{GroupX25519, "X25519"},
	} {
		t.Run(GroupName(tc.group), func(t *testing.T) {
			addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", tc.server)
			h := Hello{ServerName: "localhost", Groups: []uint16{tc.group}, Shares: []uint16{tc.group}}
			out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
			if err != nil {
				t.Fatal(err)
			}
			if !out.TLS13() || out.Group != tc.group {
				t.Fatalf("group %s, version %#x, alert %v, violation %q", GroupName(out.Group), out.Version, out.Alert, out.Violation)
			}
			if out.ShareLen != LookupGroup(tc.group).ServerShare || out.ShareErr != "" {
				t.Errorf("server share %d bytes (want %d), error %q", out.ShareLen, LookupGroup(tc.group).ServerShare, out.ShareErr)
			}
			if !out.KeyExchangeOK {
				t.Fatalf("server Finished did not verify: %q %q", out.FinishedErr, out.Violation)
			}
		})
	}
}

// A server limited to TLS_CHACHA20_POLY1305_SHA256 is decrypted with the
// built-in ChaCha20-Poly1305 and its Finished verified.
func TestOpenSSLChaCha20Poly1305(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519MLKEM768", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256")
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}, Shares: []uint16{GroupX25519MLKEM768}}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Suite != SuiteChaCha20Poly1305SHA256 || !out.KeyExchangeOK || out.SigCheck != SigCheckVerified {
		t.Fatalf("suite %#04x, key exchange ok=%v (%q %q), signature %q %q", out.Suite, out.KeyExchangeOK, out.FinishedErr, out.Violation, out.SigCheck, out.SigCheckErr)
	}
}

// Offering compress_certificate must not break a handshake with a server that
// does not compress. When OpenSSL is built with zlib (Homebrew's is not) it
// sends a CompressedCertificate: the chain is inflated, the CertificateVerify
// checked against it and the Finished verified over the compressed message.
// The compressed path is also checked live against brotli, zstd and zlib
// servers (docs/tls.md).
func TestOpenSSLCertificateCompression(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519")
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519}, Shares: []uint16{GroupX25519}, CompressCertAlgs: []uint16{CertCompBrotli, CertCompZstd, CertCompZlib}}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if !out.KeyExchangeOK {
		t.Fatalf("key exchange: %q %q alert %v", out.FinishedErr, out.Violation, out.Alert)
	}
	t.Run("compressed", func(t *testing.T) {
		switch out.CertCompression {
		case 0:
			t.Skip("this OpenSSL build sent an uncompressed Certificate (built without zlib, brotli and zstd)")
		case CertCompZlib:
			if len(out.Chain) == 0 || out.SigCheck != SigCheckVerified {
				t.Fatalf("zlib: chain %d, signature %q %q", len(out.Chain), out.SigCheck, out.SigCheckErr)
			}
		default:
			if !strings.Contains(out.SigCheckErr, "-compressed") {
				t.Fatalf("%s: the signature note must name the compression: %q", CertCompName(out.CertCompression), out.SigCheckErr)
			}
		}
	})
	if out.CertCompression == 0 && (len(out.Chain) == 0 || out.SigCheck != SigCheckVerified) {
		t.Fatalf("uncompressed: chain %d, signature %q %q", len(out.Chain), out.SigCheck, out.SigCheckErr)
	}
}

func TestOpenSSLRefusesUnsupportedGroup(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519")
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}, Shares: []uint16{GroupX25519MLKEM768}}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Alert == nil || !out.Alert.Refuses() {
		t.Fatalf("want a refusing alert, got %+v", out)
	}
}

func TestOpenSSLHelloRetryRequest(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519MLKEM768:X25519")
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}} // no share: forces an HRR

	// s_server -www serves one connection at a time, so the connection that
	// stopped at the HRR has to be closed before the next one is accepted.
	first := dialTest(t, addr)
	out, err := Handshake(first, h, Options{})
	_ = first.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !out.HRR || out.HRRGroup != GroupX25519MLKEM768 {
		t.Fatalf("stop at HRR: %+v", out)
	}
	out, err = Handshake(dialTest(t, addr), h, Options{FollowHRR: true, VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if !out.HRR || !out.KeyExchangeOK || out.Group != GroupX25519MLKEM768 {
		t.Fatalf("follow HRR: ok=%v group=%s violation=%q finished=%q alert=%v", out.KeyExchangeOK, GroupName(out.Group), out.Violation, out.FinishedErr, out.Alert)
	}
}

func TestOpenSSLPaddedHello(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519MLKEM768")
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupX25519MLKEM768}, Shares: []uint16{GroupX25519MLKEM768}, PadTo: 4000}
	out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.CHBytes != 4000 || !out.KeyExchangeOK {
		t.Fatalf("ClientHello %d bytes, key exchange ok=%v (%q)", out.CHBytes, out.KeyExchangeOK, out.Violation)
	}
}

func TestOpenSSLMLDSA(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	if !certs.hasDSA {
		t.Skip("this OpenSSL cannot create ML-DSA keys")
	}
	groups := []uint16{GroupX25519MLKEM768}

	t.Run("ML-DSA only server", func(t *testing.T) {
		addr := startOpenSSL(t, bin, "-cert", certs.dsaCert, "-key", certs.dsaKey, "-groups", "X25519MLKEM768")

		out, err := Handshake(dialTest(t, addr), Hello{ServerName: "localhost", Groups: groups, Shares: groups, SigAlgs: MLDSASigAlgs}, Options{VerifyFinished: true})
		if err != nil {
			t.Fatal(err)
		}
		if out.SigScheme != SigMLDSA65 || !out.KeyExchangeOK || len(out.Chain) != 1 {
			t.Fatalf("scheme %s ok=%v chain=%d alert=%v violation=%q", SigName(out.SigScheme), out.KeyExchangeOK, len(out.Chain), out.Alert, out.Violation)
		}
		// OpenSSL's ML-DSA CertificateVerify, checked with Go's crypto/mldsa:
		// an independent check of the content layout.
		want := SigCheckVerified
		if out.SigCheck != want {
			t.Fatalf("CertificateVerify check %q (%s), want %q", out.SigCheck, out.SigCheckErr, want)
		}

		out, err = Handshake(dialTest(t, addr), Hello{ServerName: "localhost", Groups: groups, Shares: groups}, Options{VerifyFinished: true})
		if err != nil {
			t.Fatal(err)
		}
		if out.Alert == nil || !out.Alert.Refuses() {
			t.Fatalf("classical signature algorithms against an ML-DSA-only server: %+v", out)
		}
	})

	t.Run("dual certificates", func(t *testing.T) {
		addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-dcert", certs.dsaCert, "-dkey", certs.dsaKey, "-groups", "X25519MLKEM768")

		out, err := Handshake(dialTest(t, addr), Hello{ServerName: "localhost", Groups: groups, Shares: groups}, Options{VerifyFinished: true})
		if err != nil {
			t.Fatal(err)
		}
		if SigIsPQ(out.SigScheme) || !out.KeyExchangeOK {
			t.Fatalf("default client should get the classical certificate: scheme %s ok=%v", SigName(out.SigScheme), out.KeyExchangeOK)
		}
		if out.SigCheck != SigCheckVerified {
			t.Fatalf("classical CertificateVerify %q (%s)", out.SigCheck, out.SigCheckErr)
		}
		out, err = Handshake(dialTest(t, addr), Hello{ServerName: "localhost", Groups: groups, Shares: groups, SigAlgs: MLDSASigAlgs}, Options{VerifyFinished: true})
		if err != nil {
			t.Fatal(err)
		}
		if !SigIsPQ(out.SigScheme) || !out.KeyExchangeOK {
			t.Fatalf("ML-DSA-only client should get the ML-DSA certificate: scheme %s ok=%v alert=%v", SigName(out.SigScheme), out.KeyExchangeOK, out.Alert)
		}
	})
}

// MLKEM512 has no key pair on the client side, so the handshake stops at the
// ServerHello: OpenSSL's answer (the group and a 768-byte share) is the evidence.
func TestOpenSSLProbeOnlyGroup(t *testing.T) {
	bin := opensslBin(t)
	certs := makeCerts(t, bin)
	h := Hello{ServerName: "localhost", Groups: []uint16{GroupMLKEM512}, Shares: []uint16{GroupMLKEM512}}

	t.Run("server with MLKEM512", func(t *testing.T) {
		addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "MLKEM512")
		// s_server -www serves one connection at a time: close each one before the next.
		for _, verify := range []bool{false, true} {
			conn := dialTest(t, addr)
			out, err := Handshake(conn, h, Options{VerifyFinished: verify})
			_ = conn.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !out.TLS13() || out.Group != GroupMLKEM512 || out.ShareLen != 768 || out.ShareErr != "" || out.KeyExchangeOK {
				t.Fatalf("verify=%v: group %s, version %#x, share %d bytes, share error %q, alert %v, violation %q",
					verify, GroupName(out.Group), out.Version, out.ShareLen, out.ShareErr, out.Alert, out.Violation)
			}
		}
	})
	t.Run("server without MLKEM512", func(t *testing.T) {
		addr := startOpenSSL(t, bin, "-cert", certs.ecCert, "-key", certs.ecKey, "-groups", "X25519MLKEM768:X25519")
		out, err := Handshake(dialTest(t, addr), h, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if out.Alert == nil || !out.Alert.Refuses() {
			t.Fatalf("want a refusing alert, got version %#x group %s alert %v violation %q", out.Version, GroupName(out.Group), out.Alert, out.Violation)
		}
	})
}
