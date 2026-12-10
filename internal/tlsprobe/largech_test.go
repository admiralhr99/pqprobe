package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"testing"
)

// The padded ClientHello (1900 bytes) can only explain the failure of an
// ML-KEM-768 hybrid hello; a SecP384r1MLKEM1024 hello is about 2 KB, so its
// timeout alone must not start the large-ClientHello probe.
func TestLargeCHSuspectedIgnoresMLKEM1024(t *testing.T) {
	timeout := os.ErrDeadlineExceeded
	alert := errors.New("remote error: tls: handshake failure")
	r := newRunner(context.Background(), Options{})
	r.gos["ctrl"] = outcome{state: &tls.ConnectionState{}}
	r.gos[kexKey(Hybrids[0])] = outcome{state: &tls.ConnectionState{}}
	r.gos[kexKey(Hybrids[1])] = outcome{err: alert}
	r.gos[kexKey(Hybrids[2])] = outcome{err: timeout}
	if Hybrids[2].curve != tls.SecP384r1MLKEM1024 {
		t.Fatalf("Hybrids[2] is %s", Hybrids[2].name)
	}
	if r.largeCHSuspected() {
		t.Fatal("a SecP384r1MLKEM1024 timeout alone started the large-ClientHello probe")
	}
	r.gos[kexKey(Hybrids[1])] = outcome{err: timeout}
	if !r.largeCHSuspected() {
		t.Fatal("a SecP256r1MLKEM768 timeout with a working small hello must start it")
	}
	delete(r.gos, "ctrl")
	if r.largeCHSuspected() {
		t.Fatal("without a small baseline there is nothing to compare")
	}
}
