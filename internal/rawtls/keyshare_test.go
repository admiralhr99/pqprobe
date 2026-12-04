package rawtls

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"net"
	"testing"
	"time"
)

// decodeCoefficients reads 12-bit little-endian coefficients out of b one bit at
// a time, independently of the packing code under test.
func decodeCoefficients(b []byte) []int {
	var out []int
	for i := 0; i+12 <= len(b)*8; i += 12 {
		v := 0
		for j := 0; j < 12; j++ {
			bit := int(b[(i+j)/8]>>uint((i+j)%8)) & 1
			v |= bit << j
		}
		out = append(out, v)
	}
	return out
}

// The 768 and 1024 cases are parsed by crypto/mlkem, which applies the FIPS 203
// input checks; the 512 key is built by the same function with k=2, so they test
// the construction the 512 probe relies on.
func TestRandomEncapsulationKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		k     int
		size  int
		parse func([]byte) error
	}{
		{"ML-KEM-512 (no parser in the standard library)", 2, 800, nil},
		{"ML-KEM-768", 3, 1184, func(b []byte) error { _, err := mlkem.NewEncapsulationKey768(b); return err }},
		{"ML-KEM-1024", 4, 1568, func(b []byte) error { _, err := mlkem.NewEncapsulationKey1024(b); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 100; i++ {
				ek, err := randomEncapsulationKey(tc.k)
				if err != nil {
					t.Fatal(err)
				}
				if len(ek) != tc.size {
					t.Fatalf("%d bytes, want %d", len(ek), tc.size)
				}
				coeffs := decodeCoefficients(ek[:tc.k*384])
				if len(coeffs) != tc.k*256 {
					t.Fatalf("%d coefficients, want %d", len(coeffs), tc.k*256)
				}
				for _, c := range coeffs {
					if c >= mlkemQ {
						t.Fatalf("coefficient %d is not below q", c)
					}
				}
				if tc.parse != nil {
					if err := tc.parse(ek); err != nil {
						t.Fatalf("crypto/mlkem rejects the key: %v", err)
					}
				}
			}
		})
	}
}

// The check above only means something if crypto/mlkem really rejects a
// coefficient that is not below q and accepts the largest one that is.
func TestStdlibChecksTheCoefficientRange(t *testing.T) {
	ek, err := randomEncapsulationKey(3)
	if err != nil {
		t.Fatal(err)
	}
	// Coefficients 3329 and 0 pack into 01 0d 00; 3328 and 0 into 00 0d 00.
	bad := append([]byte{0x01, 0x0d, 0x00}, ek[3:]...)
	if _, err := mlkem.NewEncapsulationKey768(bad); err == nil {
		t.Fatal("crypto/mlkem accepted a coefficient equal to q: it does not range-check, so the test above proves nothing")
	}
	edge := append([]byte{0x00, 0x0d, 0x00}, ek[3:]...)
	if _, err := mlkem.NewEncapsulationKey768(edge); err != nil {
		t.Fatalf("crypto/mlkem rejects the largest valid coefficient: %v", err)
	}
	if got := decodeCoefficients(bad[:3]); got[0] != mlkemQ || got[1] != 0 {
		t.Fatalf("decodeCoefficients disagrees with the packing used here: %v", got)
	}
}

func TestProbeOnlyShares(t *testing.T) {
	ks, err := newKeyShare(GroupX25519Kyber768Draft00)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.public) != 32+1184 {
		t.Fatalf("Kyber draft share is %d bytes, want 1216", len(ks.public))
	}
	// The draft puts the X25519 share first and the Kyber768 public key second.
	if _, err := ecdh.X25519().NewPublicKey(ks.public[:32]); err != nil {
		t.Errorf("the first 32 bytes are not an X25519 public key: %v", err)
	}
	if _, err := mlkem.NewEncapsulationKey768(ks.public[32:]); err != nil {
		t.Errorf("the last 1184 bytes are not a valid encapsulation key: %v", err)
	}

	a, err := newKeyShare(GroupMLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newKeyShare(GroupMLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.public) != 800 || bytes.Equal(a.public, b.public) {
		t.Errorf("MLKEM512 shares: %d bytes, identical=%v", len(a.public), bytes.Equal(a.public, b.public))
	}
}

// serveCanned answers the first record it reads with reply.
func serveCanned(t *testing.T, reply []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _, _ = readRecord(bufio.NewReader(c))
		_, _ = c.Write(reply)
		time.Sleep(300 * time.Millisecond)
	}()
	return ln.Addr().String()
}

// With a probe-only share the engine stops at the ServerHello even when it was
// asked to verify the Finished: it reports the group and the share size, and
// flags a share of the wrong size.
func TestProbeOnlyHandshakeStopsAtServerHello(t *testing.T) {
	for _, tc := range []struct {
		name    string
		group   uint16
		share   int
		wantErr bool
	}{
		{"Kyber draft, right size", GroupX25519Kyber768Draft00, 1120, false},
		{"Kyber draft, wrong size", GroupX25519Kyber768Draft00, 1000, true},
		{"MLKEM512, right size", GroupMLKEM512, 768, false},
		{"MLKEM512, the ML-KEM-768 size", GroupMLKEM512, 1088, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := Hello{ServerName: "localhost", Groups: []uint16{tc.group}, Shares: []uint16{tc.group}}
			addr := serveCanned(t, fakeServerHello(tc.group, make([]byte, tc.share)))
			out, err := Handshake(dialTest(t, addr), h, Options{VerifyFinished: true})
			if err != nil {
				t.Fatal(err)
			}
			if !out.TLS13() || out.Group != tc.group || out.ShareLen != tc.share || out.KeyExchangeOK || out.Violation != "" {
				t.Fatalf("%+v", out)
			}
			if (out.ShareErr != "") != tc.wantErr {
				t.Errorf("ShareErr = %q, want an error: %v", out.ShareErr, tc.wantErr)
			}
		})
	}
}
