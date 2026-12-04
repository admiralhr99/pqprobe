package sshprobe

import (
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestSSHNSAListPassesForP384Hybrid(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_10.9", []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256", "curve25519-sha256"}, nil)
	if res := r.Find("SSH-KEX-NSA-LIST"); res == nil || res.Status != check.Pass {
		t.Fatalf("%+v", res)
	}
}

func TestSSHNSAListInfoForX25519Hybrid(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_9.6", []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, nil)
	res := r.Find("SSH-KEX-NSA-LIST")
	if res == nil || res.Status != check.Info || !strings.Contains(res.Detail, "inventory") {
		t.Fatalf("%+v", res)
	}
	if r.Posture != check.PosturePQ {
		t.Fatalf("an advisory must not change the posture, got %s", r.Posture)
	}
}

func TestSSHNSAListAbsentWithoutPQ(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_8.2", []string{"curve25519-sha256"}, nil)
	if r.Find("SSH-KEX-NSA-LIST") != nil {
		t.Fatal("no PQ hybrid offered: the advisory result would only be noise")
	}
}
