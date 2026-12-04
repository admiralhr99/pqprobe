package tlsprobe

import (
	"crypto/elliptic"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestNSAListPassesForP384MLKEM1024(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}))
	res := r.Find("TLS-NSA-LIST")
	if res == nil || res.Status != check.Pass {
		t.Fatalf("P-384 + ML-KEM-1024 should pass: %+v", res)
	}
	if r.Posture != check.PosturePQ {
		t.Fatalf("posture %s", r.Posture)
	}
}

func TestNSAListInfoForX25519OnlyHybrid(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}))
	res := r.Find("TLS-NSA-LIST")
	if res == nil || res.Status != check.Info || !strings.Contains(res.Detail, "256-bit") {
		t.Fatalf("X25519MLKEM768-only should be an info with the 256-bit note: %+v", res)
	}
	if r.Posture != check.PosturePQ {
		t.Fatalf("an advisory must not change the posture, got %s", r.Posture)
	}
}

func TestNSAListNeverWarnsOrFails(t *testing.T) {
	for _, c := range []bool{true, false} {
		for _, any := range []bool{true, false} {
			if st := nsaAlignment(c, any).Status; st != check.Pass && st != check.Info {
				t.Fatalf("nsaAlignment(%v,%v) = %s", c, any, st)
			}
		}
	}
}

func TestLeafP256CertMentionsInventory(t *testing.T) {
	r := probe(t, startServer(t, &tls.Config{Certificates: []tls.Certificate{chainFor(t, elliptic.P384(), true)}}))
	res := r.Find("TLS-CERT")
	if res == nil || res.Status != check.Info || !strings.Contains(res.Detail, "inventory") {
		t.Fatalf("P-256 leaf should carry the inventory note: %+v", res)
	}
}
