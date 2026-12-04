package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/input"
)

func TestLoadKnownHosts(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(good, []byte("host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ssh := []input.Target{{Host: "h", Port: 22, Service: input.ServiceSSH}}
	tlsOnly := []input.Target{{Host: "h", Port: 443, Service: input.ServiceTLS}}

	a, _, _ := testApp()
	a.defaultKnownHosts = filepath.Join(dir, "missing")
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts != nil {
		t.Fatalf("a missing default file must be ignored: %v %v", err, a.knownHosts)
	}
	a.defaultKnownHosts = good
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts == nil {
		t.Fatalf("default file not loaded: %v", err)
	}
	if err := a.loadKnownHosts(tlsOnly); err != nil || a.knownHosts != nil {
		t.Fatal("known_hosts must not be read without an SSH target")
	}
	a.o.knownHosts = "none"
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts != nil {
		t.Fatal("none must turn it off")
	}
	a.o.knownHosts = filepath.Join(dir, "absent")
	if err := a.loadKnownHosts(ssh); err == nil || !strings.Contains(err.Error(), "--known-hosts") {
		t.Fatalf("an explicit missing file must be an error: %v", err)
	}
}
