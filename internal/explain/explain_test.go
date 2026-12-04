package explain

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLookupAndRender(t *testing.T) {
	e, ok := Lookup("tls-12-rsa-kex")
	if !ok || !strings.Contains(Render(e), "Remove TLS_RSA_*") {
		t.Fatalf("lookup/render failed: %v %+v", ok, e)
	}
	if _, ok := Lookup("NOPE"); ok {
		t.Fatal("unknown ID found")
	}
}

func TestNoDuplicateOrEmptyEntries(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range catalog {
		if seen[e.ID] {
			t.Errorf("duplicate %s", e.ID)
		}
		seen[e.ID] = true
		if e.Why == "" || e.Fix == "" {
			t.Errorf("%s has an empty field", e.ID)
		}
	}
}

// Every ID emitted by the probes must be explainable, so `pqprobe explain`
// never says "unknown" for something a report printed.
func TestEveryEmittedIDHasAnEntry(t *testing.T) {
	// Any quoted literal shaped like an ID counts, so IDs passed through table
	// fields or struct literals ({"TLS-PURE-MLKEM768", ...}) are caught too.
	// A literal ending in a dash is a prefix ("TLS-KEX-"), not an ID.
	re := regexp.MustCompile(`"((?:TLS|SSH|WG|LOCAL|TS)-[A-Z0-9]+(?:-[A-Z0-9]+)*)"`)
	root := filepath.Join("..")
	var missing []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if _, ok := Lookup(m[1]); !ok {
				missing = append(missing, m[1]+" ("+p+")")
			}
		}
		return nil
	})
	// Hybrid group IDs are built from the group name at runtime.
	for _, id := range []string{"TLS-KEX-X25519MLKEM768", "TLS-KEX-SECP256R1MLKEM768", "TLS-KEX-SECP384R1MLKEM1024"} {
		if _, ok := Lookup(id); !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("no explain entry for: %v", missing)
	}
}
