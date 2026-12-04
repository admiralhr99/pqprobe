package sshprobe

import (
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestNegotiateFollowsTheClientList(t *testing.T) {
	client := []string{"mlkem768x25519-sha256", "curve25519-sha256"}
	// the server's order is irrelevant: the client's first supported entry wins
	for _, server := range [][]string{
		{"mlkem768x25519-sha256", "curve25519-sha256"},
		{"curve25519-sha256", "mlkem768x25519-sha256"},
	} {
		if got := negotiate(client, server); got != "mlkem768x25519-sha256" {
			t.Errorf("server %v: got %q", server, got)
		}
	}
	if got := negotiate(client, []string{"curve25519-sha256"}); got != "curve25519-sha256" {
		t.Errorf("fallback: got %q", got)
	}
	if got := negotiate(client, []string{"diffie-hellman-group14-sha256"}); got != "" {
		t.Errorf("nothing in common: got %q", got)
	}
}

func outcomes(kex ...string) *check.Report {
	rep := check.New("ssh", "t:22")
	rep.Posture = check.PosturePQ
	addClientOutcomes(rep, &KexInit{Kex: kex})
	return rep
}

func TestClientOutcomesScenarios(t *testing.T) {
	t.Run("default client gets the 10.0 hybrid", func(t *testing.T) {
		r := outcomes("curve25519-sha256", "mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com")
		o := r.Find("SSH-CLIENT-OUTCOMES")
		if o.Status != check.Pass || o.Evidence != check.EvidenceDerived {
			t.Fatalf("%+v", o)
		}
		for _, want := range []string{
			"OpenSSH 10.0+ default -> mlkem768x25519-sha256 (PQ)",
			"OpenSSH 9.0-9.8 default -> curve25519-sha256 (classical)",
			"OpenSSH 8.x and older -> curve25519-sha256 (classical)",
		} {
			if !strings.Contains(o.Detail, want) {
				t.Errorf("missing %q in %q", want, o.Detail)
			}
		}
		if r.Posture != check.PosturePQ || r.Mode != check.ModeHybridPreferred || r.Fallback != check.FallbackAccepted {
			t.Fatalf("posture %s mode %s fallback %s", r.Posture, r.Mode, r.Fallback)
		}
	})
	t.Run("sntrup-era client is covered by the @openssh.com name", func(t *testing.T) {
		r := outcomes("sntrup761x25519-sha512@openssh.com", "curve25519-sha256")
		if o := r.Find("SSH-CLIENT-OUTCOMES"); !strings.Contains(o.Detail, "OpenSSH 9.0-9.8 default -> sntrup761x25519-sha512@openssh.com (PQ)") {
			t.Fatalf("%s", o.Detail)
		}
	})
	t.Run("only non-default hybrids: stock clients stay classical", func(t *testing.T) {
		r := outcomes("mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "curve25519-sha256")
		o := r.Find("SSH-CLIENT-OUTCOMES")
		if o.Status != check.Warn || o.Fix == "" || !strings.Contains(o.Detail, "OpenSSH 10.0+ default -> curve25519-sha256 (classical)") {
			t.Fatalf("%+v", o)
		}
		if r.Posture != check.PosturePartial || r.Mode != check.ModeClassicalPreferred {
			t.Fatalf("posture %s mode %s", r.Posture, r.Mode)
		}
	})
	t.Run("hybrid-only server the default client cannot reach", func(t *testing.T) {
		r := outcomes("mlkem1024nistp384-sha384")
		o := r.Find("SSH-CLIENT-OUTCOMES")
		if o.Status != check.Warn || !strings.Contains(o.Detail, "no common KEX, the connection fails") {
			t.Fatalf("%+v", o)
		}
		if r.Mode != check.ModeHybridRequired || r.Fallback != check.FallbackRefused {
			t.Fatalf("mode %s fallback %s", r.Mode, r.Fallback)
		}
	})
	t.Run("hybrid-only server stock clients can reach", func(t *testing.T) {
		r := outcomes("mlkem768x25519-sha256", "ext-info-s")
		if o := r.Find("SSH-CLIENT-OUTCOMES"); o.Status != check.Pass {
			t.Fatalf("%+v", o)
		}
		if r.Mode != check.ModeHybridRequired || r.Fallback != check.FallbackRefused {
			t.Fatalf("mode %s fallback %s", r.Mode, r.Fallback)
		}
	})
	t.Run("no PQ at all is informational, the PQ result carries the failure", func(t *testing.T) {
		r := outcomes("curve25519-sha256", "diffie-hellman-group14-sha256")
		o := r.Find("SSH-CLIENT-OUTCOMES")
		if o.Status != check.Info || r.Mode != check.ModeClassicalOnly || r.Fallback != check.FallbackAccepted {
			t.Fatalf("%+v mode %s fallback %s", o, r.Mode, r.Fallback)
		}
	})
}

func TestAnalyzeSetsPostureFromOutcomes(t *testing.T) {
	r := analyze("SSH-2.0-OpenSSH_10.5", []string{"mlkem768nistp256-sha256", "curve25519-sha256"}, []string{"ssh-ed25519"})
	if r.Posture != check.PosturePartial {
		t.Fatalf("a server whose only hybrid is a non-default one is partial for stock clients, got %s", r.Posture)
	}
	if r.Find("SSH-KEX-PQ").Status != check.Pass {
		t.Fatal("the hybrid is still advertised")
	}
}
