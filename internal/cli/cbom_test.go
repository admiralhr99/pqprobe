package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestCBOMFormatAndSecurityLevels(t *testing.T) {
	reps := sampleReports()
	reps[0].Add(check.Result{ID: "TLS-KEX-SECP384R1MLKEM1024", Title: "SecP384r1MLKEM1024", Status: check.Pass, Evidence: check.EvidenceHandshake})
	reps[0].Results[1].Raw = hostile()

	var buf bytes.Buffer
	if err := render(&buf, formatCBOM, "v0.5.0", reps, false); err != nil {
		t.Fatal(err)
	}
	var doc cbomDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid CBOM JSON: %v\n%s", err, buf.String())
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Version != 1 {
		t.Errorf("unexpected header: %+v", doc)
	}
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.SerialNumber) != len("urn:uuid:")+36 {
		t.Errorf("bad serialNumber: %q", doc.SerialNumber)
	}
	if len(doc.Metadata.Tools.Components) != 1 || doc.Metadata.Tools.Components[0].Name != "pqprobe" || doc.Metadata.Tools.Components[0].Version != "v0.5.0" {
		t.Errorf("unexpected tool metadata: %+v", doc.Metadata.Tools)
	}
	if strings.Contains(buf.String(), "\x1b") || strings.ContainsRune(buf.String(), 0x202e) {
		t.Error("unsafe control or bidi character reached CBOM output")
	}

	gotLevel := map[string]int{}
	protos := 0
	for _, c := range doc.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties == nil {
			t.Errorf("component %q is not a cryptographic-asset", c.Name)
			continue
		}
		switch c.CryptoProperties.AssetType {
		case "protocol":
			protos++
		case "algorithm":
			if c.CryptoProperties.AlgorithmProperties != nil && c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != nil {
				gotLevel[c.Name] = *c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel
			}
		}
	}
	if protos != 2 {
		t.Errorf("got %d protocol components, want 2", protos)
	}
	if gotLevel["X25519MLKEM768"] != 3 {
		t.Errorf("X25519MLKEM768 level = %d, want 3", gotLevel["X25519MLKEM768"])
	}
	if gotLevel["SecP384r1MLKEM1024"] != 5 {
		t.Errorf("SecP384r1MLKEM1024 level = %d, want 5", gotLevel["SecP384r1MLKEM1024"])
	}
}

func TestCBOMEmptyScanHasEmptyComponentsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := render(&buf, formatCBOM, "v0.5.0", nil, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"components": []`) {
		t.Errorf("empty scan CBOM should have an empty components array:\n%s", buf.String())
	}
}

// cbomScan is a scan with one report per protocol family the CBOM maps.
func cbomScan() []*check.Report {
	tls := check.New("tls", "srv.example:443")
	tls.Posture = check.PosturePQ
	tls.Add(check.Result{ID: "TLS-13", Title: "TLS 1.3", Status: check.Pass})
	tls.Add(check.Result{ID: "TLS-KEX-X25519MLKEM768", Status: check.Pass, Evidence: check.EvidenceHandshake})
	tls.Add(check.Result{ID: "TLS-KEX-SECP256R1MLKEM768", Status: check.Fail, Evidence: check.EvidenceAlert})
	tls.Add(check.Result{ID: "TLS-KEX-NEGOTIATED", Status: check.Pass, Detail: "X25519MLKEM768", Evidence: check.EvidenceHandshake})
	tls.Add(check.Result{ID: "TLS-QUIC-PQ", Status: check.Pass, Evidence: check.EvidenceKeyShare})
	tls.Add(check.Result{ID: "TLS-PURE-MLKEM768", Status: check.Pass, Evidence: check.EvidenceHandshake})

	old := check.New("tls", "legacy.example:443")
	old.Posture = check.PostureClassical
	old.Add(check.Result{ID: "TLS-KEX-NEGOTIATED", Status: check.Warn, Detail: "X25519 (server prefers classical although it supports a hybrid group)", Evidence: check.EvidenceHandshake})

	ssh := check.New("ssh", "host.example:22")
	ssh.Add(check.Result{ID: "SSH-KEX-PQ", Status: check.Pass, Detail: "mlkem768x25519-sha256, sntrup761x25519-sha512", Evidence: check.EvidenceAdvertised})
	ssh.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "sntrup761x25519-sha512", Status: check.Pass, Evidence: check.EvidenceHandshake})
	ssh.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "mlkem768x25519-sha256", Status: check.Pass, Evidence: check.EvidenceHandshake})

	wg := check.New("wireguard-conf", "/etc/wireguard/wg0.conf")
	wg.Posture = check.PosturePartial
	return []*check.Report{tls, old, ssh, wg}
}

func TestCBOMOneAssetPerAlgorithmAndLinks(t *testing.T) {
	var buf bytes.Buffer
	if err := render(&buf, formatCBOM, "v1", cbomScan(), false); err != nil {
		t.Fatal(err)
	}
	var doc cbomDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	byRef := map[string]cbomComponent{}
	for _, c := range doc.Components {
		if _, dup := byRef[c.BOMRef]; dup {
			t.Fatalf("bom-ref %q is not unique", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	proto := func(ref string) *cbomProtoProps { return byRef[ref].CryptoProperties.ProtocolProperties }
	if p := proto("target-1"); p.Type != "tls" || p.Version != "1.3" || len(p.CryptoRefArray) != 2 {
		t.Fatalf("tls protocol: %+v (want X25519MLKEM768 once and MLKEM768)", p)
	}
	hy := byRef["target-1/x25519mlkem768"]
	got := map[string]string{}
	for _, p := range hy.Properties {
		got[p.Name] = p.Value
	}
	if got["pqprobe:checks"] != "TLS-KEX-X25519MLKEM768,TLS-KEX-NEGOTIATED,TLS-QUIC-PQ" || got["pqprobe:evidence"] != check.EvidenceHandshake {
		t.Errorf("one asset gathers every check and keeps the strongest evidence: %+v", got)
	}
	if a := hy.CryptoProperties.AlgorithmProperties; a.Primitive != "kem" || *a.NISTQuantumSecurityLevel != 3 || hy.CryptoProperties.OID != "" {
		t.Errorf("hybrid: %+v oid %q", a, hy.CryptoProperties.OID)
	}
	if pure := byRef["target-1/mlkem768"]; pure.CryptoProperties.OID != "2.16.840.1.101.3.4.4.2" {
		t.Errorf("ML-KEM-768 OID: %+v", pure.CryptoProperties)
	}
	if p := proto("target-2"); p.Version != "" || len(p.CryptoRefArray) != 1 {
		t.Fatalf("classical tls: %+v", p)
	}
	if x := byRef["target-2/x25519"].CryptoProperties; *x.AlgorithmProperties.NISTQuantumSecurityLevel != 0 || x.OID != "1.3.101.110" || x.AlgorithmProperties.Primitive != "key-agree" {
		t.Errorf("X25519 negotiated with a warning is still inventoried, level 0: %+v", x.AlgorithmProperties)
	}
	if p := proto("target-3"); p.Type != "ssh" || p.Version != "2.0" || len(p.CryptoRefArray) != 2 {
		t.Fatalf("ssh: %+v (advertised-only names stay out)", p)
	}
	if lvl := byRef["target-3/sntrup761x25519-sha512"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; lvl != nil {
		t.Errorf("NIST assigned sntrup761 no category, got %d", *lvl)
	}
	if lvl := byRef["target-3/mlkem768x25519-sha256"].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; lvl == nil || *lvl != 3 {
		t.Errorf("mlkem768x25519-sha256 level: %v", lvl)
	}
	if p := proto("target-4"); p.Type != "other" || len(p.CryptoRefArray) != 0 {
		t.Fatalf("WireGuard has no CycloneDX protocol type: %+v", p)
	}
	for ref, c := range byRef {
		if c.CryptoProperties.AssetType != "protocol" {
			continue
		}
		for _, r := range c.CryptoProperties.ProtocolProperties.CryptoRefArray {
			if _, ok := byRef[r]; !ok {
				t.Errorf("%s links to missing %s", ref, r)
			}
		}
	}
}

// TestCBOMSample writes CBOM samples for the CI schema check: with
// PQPROBE_CBOM_OUT set, the files are validated against the official
// CycloneDX bom-1.6 JSON schema (see .github/workflows/ci.yml).
func TestCBOMSample(t *testing.T) {
	dir := os.Getenv("PQPROBE_CBOM_OUT")
	if dir == "" {
		t.Skip("PQPROBE_CBOM_OUT is not set")
	}
	for name, reps := range map[string][]*check.Report{"scan": cbomScan(), "sample": sampleReports(), "empty": nil} {
		var buf bytes.Buffer
		if err := render(&buf, formatCBOM, "v1", reps, false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cbom-"+name+".json"), buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
