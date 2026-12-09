package rawtls

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func TestParseCompressedCertificateZlibAndBrotli(t *testing.T) {
	// Build a minimal TLS 1.3 Certificate body with one synthetic 4-byte DER cert.
	var certBody builder
	certBody.vec8(func() {}) // empty certificate_request_context
	certBody.vec24(func() {
		certBody.vec24(func() { certBody.raw([]byte{0x30, 0x02, 0x05, 0x00}) })
		certBody.vec16(func() {}) // no extensions
	})

	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(certBody.b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	var msg builder
	msg.u16(CertCompZlib)
	msg.b = append(msg.b, byte(len(certBody.b)>>16), byte(len(certBody.b)>>8), byte(len(certBody.b)))
	msg.vec24(func() { msg.raw(zbuf.Bytes()) })

	alg, chain, err := parseCompressedCertificate(msg.b)
	if err != nil {
		t.Fatalf("zlib CompressedCertificate: %v", err)
	}
	if alg != CertCompZlib || len(chain) != 1 || !bytes.Equal(chain[0], []byte{0x30, 0x02, 0x05, 0x00}) {
		t.Fatalf("got alg=%d chain=%x", alg, chain)
	}

	// Brotli returns the algorithm without attempting decompression.
	var brMsg builder
	brMsg.u16(CertCompBrotli)
	brMsg.b = append(brMsg.b, 0, 0, 10)
	brMsg.vec24(func() { brMsg.raw([]byte{1, 2, 3, 4}) })
	alg, chain, err = parseCompressedCertificate(brMsg.b)
	if err != nil || alg != CertCompBrotli || chain != nil {
		t.Fatalf("brotli: alg=%d chain=%v err=%v", alg, chain, err)
	}

	// Zero uncompressed length must be rejected.
	var bad builder
	bad.u16(CertCompZlib)
	bad.b = append(bad.b, 0, 0, 0)
	bad.vec24(func() { bad.raw([]byte{1}) })
	if _, _, err := parseCompressedCertificate(bad.b); err == nil {
		t.Fatal("zero uncompressed length accepted")
	}
}
