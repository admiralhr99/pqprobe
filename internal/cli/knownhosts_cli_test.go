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
	a.defaultKnownHosts = []string{filepath.Join(dir, "missing")}
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts != nil {
		t.Fatalf("a missing default file must be ignored: %v %v", err, a.knownHosts)
	}
	a.defaultKnownHosts = []string{good}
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

	global := filepath.Join(dir, "ssh_known_hosts")
	if err := os.WriteFile(global, []byte("global ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(bad, []byte(strings.Repeat("x", 1<<20+1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.o.knownHosts = ""
	// ssh's user and global files are read together, in order; a missing file
	// or one that fails to parse is skipped without dropping the others.
	a.defaultKnownHosts = []string{good, filepath.Join(dir, "missing"), bad, global}
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts == nil || a.knownHosts.Path != good+", "+global {
		t.Fatalf("expected user + global, got err=%v kh=%+v", err, a.knownHosts)
	}
	// Only the global file: still read.
	a.defaultKnownHosts = []string{filepath.Join(dir, "missing"), global}
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts == nil || a.knownHosts.Path != global {
		t.Fatalf("expected the global file alone, got err=%v kh=%+v", err, a.knownHosts)
	}
	// An explicit --known-hosts reads that file alone.
	a.o.knownHosts = good
	if err := a.loadKnownHosts(ssh); err != nil || a.knownHosts == nil || a.knownHosts.Path != good {
		t.Fatalf("explicit --known-hosts must read only that file, got err=%v kh=%+v", err, a.knownHosts)
	}
}
