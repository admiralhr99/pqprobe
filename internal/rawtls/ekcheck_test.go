package rawtls

import (
	"crypto/tls"
	"testing"
)

// Go's TLS server runs the FIPS 203 encapsulation-key check: every hybrid
// share with a coefficient of 4095 must be refused, and the same share with a
// valid key must be accepted, so only the coefficient differs.
func TestInvalidEncapsulationKeyIsRefused(t *testing.T) {
	for _, g := range []struct {
		id    uint16
		curve tls.CurveID
	}{
		{GroupX25519MLKEM768, tls.X25519MLKEM768},
		{GroupSecp256r1MLKEM768, tls.SecP256r1MLKEM768},
		{GroupSecp384r1MLKEM1024, tls.SecP384r1MLKEM1024},
	} {
		addr := serveTLS(t, cfg13(t, g.curve))
		h := Hello{ServerName: "localhost", Groups: []uint16{g.id}, Shares: []uint16{g.id}}
		ok, err := Handshake(dialTest(t, addr), h, Options{})
		if err != nil || ok.Group != g.id {
			t.Fatalf("%s: valid share not accepted: %+v %v", GroupName(g.id), ok, err)
		}
		h.InvalidEncapsulationKey = true
		bad, err := Handshake(dialTest(t, addr), h, Options{})
		if err != nil {
			t.Fatalf("%s: %v", GroupName(g.id), err)
		}
		if bad.Alert == nil || bad.Alert.Desc != 47 {
			t.Fatalf("%s: want illegal_parameter for an out-of-range coefficient, got %+v", GroupName(g.id), bad)
		}
	}
}

func TestInvalidEKLayout(t *testing.T) {
	for _, g := range []uint16{GroupX25519MLKEM768, GroupSecp256r1MLKEM768, GroupSecp384r1MLKEM1024, GroupMLKEM768, GroupMLKEM1024} {
		ks, err := newKeyShare(g)
		if err != nil {
			t.Fatal(err)
		}
		bad := invalidEK(ks)
		off := ekOffset(g)
		if !bad.probeOnly || len(bad.public) != len(ks.public) {
			t.Fatalf("%s: %+v", GroupName(g), bad)
		}
		if c := uint16(bad.public[off]) | uint16(bad.public[off+1]&0x0f)<<8; c != 4095 {
			t.Fatalf("%s: first coefficient %d", GroupName(g), c)
		}
		for i := range ks.public {
			if i != off && i != off+1 && bad.public[i] != ks.public[i] {
				t.Fatalf("%s: byte %d changed", GroupName(g), i)
			}
		}
		if ks.public[off] == 0xff && ks.public[off+1]&0x0f == 0x0f {
			t.Fatalf("%s: original key already had 4095", GroupName(g))
		}
	}
	x, _ := newKeyShare(GroupX25519)
	if invalidEK(x) != x {
		t.Fatal("a share without ML-KEM must be returned unchanged")
	}
}
