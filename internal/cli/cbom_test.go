package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

func cbomRender(t *testing.T, format string, reps []*check.Report) (cbomDoc, string) {
	t.Helper()
	var buf bytes.Buffer
	if err := render(&buf, format, "v1", reps, false); err != nil {
		t.Fatal(err)
	}
	var doc cbomDoc
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid CBOM JSON: %v\n%s", err, buf.String())
	}
	return doc, buf.String()
}

func TestCBOMFormatAndSecurityLevels(t *testing.T) {
	reps := sampleReports()
	reps[0].Add(check.Result{ID: "TLS-KEX-SECP384R1MLKEM1024", Title: "SecP384r1MLKEM1024", Status: check.Pass, Evidence: check.EvidenceHandshake})
	reps[0].Results[1].Raw = hostile()

	for format, spec := range map[string]string{formatCBOM: "1.7", formatCBOM16: "1.6"} {
		doc, out := cbomRender(t, format, reps)
		if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != spec || doc.Version != 1 {
			t.Errorf("%s: unexpected header: %+v", format, doc)
		}
		if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.SerialNumber) != len("urn:uuid:")+36 {
			t.Errorf("bad serialNumber: %q", doc.SerialNumber)
		}
		if len(doc.Metadata.Tools.Components) != 1 || doc.Metadata.Tools.Components[0].Name != "pqprobe" || doc.Metadata.Tools.Components[0].Version != "v1" {
			t.Errorf("unexpected tool metadata: %+v", doc.Metadata.Tools)
		}
		if strings.Contains(out, "\x1b") || strings.ContainsRune(out, 0x202e) {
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
				if c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != nil {
					gotLevel[c.Name] = *c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel
				}
			}
		}
		if protos != 2 || gotLevel["X25519MLKEM768"] != 3 || gotLevel["SecP384r1MLKEM1024"] != 5 {
			t.Errorf("%s: %d protocols, levels %v", format, protos, gotLevel)
		}
	}
}

func TestCBOMEmptyScanHasEmptyComponentsArray(t *testing.T) {
	_, out := cbomRender(t, formatCBOM, nil)
	if !strings.Contains(out, `"components": []`) {
		t.Errorf("empty scan CBOM should have an empty components array:\n%s", out)
	}
}

func TestCBOMVersionFlag(t *testing.T) {
	for _, tc := range []struct {
		o    opts
		want string
		bad  bool
	}{
		{opts{formatFlag: "cbom"}, formatCBOM, false},
		{opts{formatFlag: "cbom", cbomVersion: "1.7"}, formatCBOM, false},
		{opts{formatFlag: "cbom", cbomVersion: "1.6"}, formatCBOM16, false},
		{opts{formatFlag: "json", cbomVersion: "1.6"}, formatJSON, false},
		{opts{formatFlag: "cbom", cbomVersion: "1.5"}, "", true},
	} {
		got, err := tc.o.format()
		if (err != nil) != tc.bad || got != tc.want {
			t.Errorf("%+v: %q %v", tc.o, got, err)
		}
	}
	if _, err := parseFormat(formatCBOM16); err == nil {
		t.Error("cbom-1.6 is not a --format value")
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
	tls.Add(check.Result{ID: "TLS-MLDSA", Status: check.Pass, Detail: tlsprobe.MLDSAAuthPrefix + "mldsa65 (post-quantum signature)", Evidence: check.EvidenceHandshake})
	tls.Add(check.Result{ID: "TLS-CERT", Status: check.Info, Detail: tlsprobe.LeafKeyPrefix + "ECDSA-P-256, signature ECDSA-SHA384, chain 2 certs / 1400 bytes", Evidence: check.EvidenceHandshake})
	tls.TLS = &check.TLSFacts{CipherSuite: "TLS_AES_128_GCM_SHA256", CipherSuiteID: "0x1301", Leaf: &check.Leaf{
		Subject: "CN=srv.example", Issuer: "CN=Example CA,O=Example", Serial: "0B:35:82",
		NotBefore: "2026-11-01T00:00:00Z", NotAfter: "2027-01-30T00:00:00Z",
		SHA256:     "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
		SPKISHA256: "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
		KeyAlg:     "ECDSA-P-256", KeyBits: 256, SigAlg: "ECDSA-SHA384",
	}}

	old := check.New("tls", "legacy.example:443")
	old.Posture = check.PostureClassical
	old.Add(check.Result{ID: "TLS-13", Status: check.Fail, Detail: tlsprobe.TLS12OnlyDetail})
	old.Add(check.Result{ID: "TLS-KEX-NEGOTIATED", Status: check.Warn, Detail: "X25519 (server prefers classical although it supports a hybrid group)", Evidence: check.EvidenceHandshake})
	old.Add(check.Result{ID: "TLS-CERT", Status: check.Info, Detail: tlsprobe.LeafKeyPrefix + "RSA-2048, signature SHA256-RSA, chain 2 certs / 2400 bytes", Evidence: check.EvidenceHandshake})

	ssh := check.New("ssh", "host.example:22")
	ssh.Add(check.Result{ID: "SSH-KEX-PQ", Status: check.Pass, Detail: "mlkem768x25519-sha256, sntrup761x25519-sha512", Evidence: check.EvidenceAdvertised})
	ssh.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "sntrup761x25519-sha512", Status: check.Pass, Detail: sshprobe.ConfirmedSigPrefix + "ssh-ed25519 signature over the exchange hash verified (1039-byte server value)", Evidence: check.EvidenceHandshake})
	ssh.Add(check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "mlkem768x25519-sha256", Status: check.Pass, Detail: sshprobe.ConfirmedSigPrefix + "ssh-ed25519 signature over the exchange hash verified (1120-byte server value)", Evidence: check.EvidenceHandshake})
	ssh.Add(check.Result{ID: "SSH-HOSTKEY-PQ", Status: check.Pass, Detail: "ssh-mldsa44-ed25519; a stock OpenSSH 10.6+ client still picks ssh-ed25519" + sshprobe.ObservedHostKeyMarker + "ssh-mldsa44-ed25519 signature over the exchange hash verified", Evidence: check.EvidenceHandshake})

	wg := check.New("wireguard-conf", "/etc/wireguard/wg0.conf")
	wg.Posture = check.PosturePartial
	return []*check.Report{tls, old, ssh, wg}
}

func cbomIndex(t *testing.T, doc cbomDoc) map[string]cbomComponent {
	t.Helper()
	byRef := map[string]cbomComponent{}
	for _, c := range doc.Components {
		if _, dup := byRef[c.BOMRef]; dup {
			t.Fatalf("bom-ref %q is not unique", c.BOMRef)
		}
		byRef[c.BOMRef] = c
	}
	// Every reference resolves.
	refs := func(c cbomComponent) []string {
		var out []string
		cp := c.CryptoProperties
		if pp := cp.ProtocolProperties; pp != nil {
			out = append(out, pp.CryptoRefArray...)
			for _, r := range pp.Related {
				out = append(out, r.Ref)
			}
		}
		if cert := cp.CertificateProperties; cert != nil {
			out = append(out, cert.SignatureAlgorithmRef, cert.SubjectPublicKeyRef)
		}
		if rcm := cp.RelatedCryptoMaterial; rcm != nil {
			out = append(out, rcm.AlgorithmRef)
		}
		return out
	}
	for ref, c := range byRef {
		for _, r := range refs(c) {
			if _, ok := byRef[r]; r != "" && !ok {
				t.Errorf("%s links to missing %s", ref, r)
			}
		}
	}
	return byRef
}

func relatedRefs(pp *cbomProtoProps, typ string) []string {
	var out []string
	for _, r := range pp.Related {
		if r.Type == typ {
			out = append(out, r.Ref)
		}
	}
	return out
}

func props(c cbomComponent) map[string]string {
	m := map[string]string{}
	for _, p := range c.Properties {
		m[p.Name] = p.Value
	}
	return m
}

func TestCBOM17Model(t *testing.T) {
	doc, out := cbomRender(t, formatCBOM, cbomScan())
	if strings.Contains(out, "cryptoRefArray") {
		t.Error("1.7 output uses the deprecated cryptoRefArray")
	}
	byRef := cbomIndex(t, doc)
	proto := func(ref string) *cbomProtoProps { return byRef[ref].CryptoProperties.ProtocolProperties }

	p := proto("target-1")
	algs := relatedRefs(p, "algorithm")
	want := []string{"target-1/x25519mlkem768", "target-1/mlkem768", "target-1/mldsa65", "target-1/ecdsa-p-256", "target-1/ecdsa-sha384"}
	if p.Type != "tls" || p.Version != "1.3" || !slices.Equal(algs, want) {
		t.Fatalf("tls protocol: %+v (algorithms %v, want %v)", p, algs, want)
	}
	if certs := relatedRefs(p, "certificate"); !slices.Equal(certs, []string{"target-1/certificate"}) {
		t.Errorf("certificate link: %v", certs)
	}
	if len(p.CipherSuites) != 1 {
		t.Fatalf("cipher suites: %+v", p.CipherSuites)
	}
	cs := p.CipherSuites[0]
	if cs.Name != "TLS_AES_128_GCM_SHA256" || !slices.Equal(cs.Identifiers, []string{"0x1301"}) ||
		!slices.Equal(cs.TLSGroups, []string{"X25519MLKEM768", "MLKEM768"}) || !slices.Equal(cs.TLSSignatureSchemes, []string{"mldsa65"}) {
		t.Errorf("cipher suite: %+v", cs)
	}

	// QUIC has a protocol asset of its own, linked to the hybrid it saw.
	q := byRef["target-1/quic"]
	if q.CryptoProperties == nil || q.CryptoProperties.ProtocolProperties.Type != "quic" ||
		!slices.Equal(relatedRefs(q.CryptoProperties.ProtocolProperties, "algorithm"), []string{"target-1/x25519mlkem768"}) ||
		!slices.Equal(q.CryptoProperties.ProtocolProperties.CipherSuites[0].TLSGroups, []string{"X25519MLKEM768"}) {
		t.Errorf("quic protocol: %+v", q.CryptoProperties)
	}
	if got := props(byRef["target-1/x25519mlkem768"]); got["pqprobe:checks"] != "TLS-KEX-X25519MLKEM768,TLS-KEX-NEGOTIATED,TLS-QUIC-PQ" || got["pqprobe:evidence"] != check.EvidenceHandshake {
		t.Errorf("one asset gathers every check and keeps the strongest evidence: %+v", got)
	}

	alg := func(ref string) *cbomAlgoProps { return byRef[ref].CryptoProperties.AlgorithmProperties }
	if a := alg("target-1/x25519mlkem768"); a.Primitive != "kem" || *a.NISTQuantumSecurityLevel != 3 || a.AlgorithmFamily != "" {
		t.Errorf("a hybrid has no single CycloneDX family: %+v", a)
	}
	if a := alg("target-1/mlkem768"); a.AlgorithmFamily != "ML-KEM" || byRef["target-1/mlkem768"].CryptoProperties.OID != "2.16.840.1.101.3.4.4.2" {
		t.Errorf("ML-KEM-768: %+v", a)
	}
	if a := alg("target-1/mldsa65"); a.AlgorithmFamily != "ML-DSA" || *a.NISTQuantumSecurityLevel != 3 {
		t.Errorf("ML-DSA-65: %+v", a)
	}
	if a := alg("target-1/ecdsa-p-256"); a.AlgorithmFamily != "ECDSA" || a.EllipticCurve != "nist/P-256" || *a.NISTQuantumSecurityLevel != 0 {
		t.Errorf("ECDSA P-256 leaf key: %+v", a)
	}
	if a := alg("target-1/ecdsa-sha384"); a.AlgorithmFamily != "ECDSA" || byRef["target-1/ecdsa-sha384"].CryptoProperties.OID != "1.2.840.10045.4.3.3" {
		t.Errorf("certificate signature: %+v", a)
	}

	cert := byRef["target-1/certificate"].CryptoProperties
	cp := cert.CertificateProperties
	if cert.AssetType != "certificate" || cp.SubjectName != "CN=srv.example" || cp.IssuerName != "CN=Example CA,O=Example" ||
		cp.SerialNumber != "0B:35:82" || cp.Fingerprint == nil || cp.Fingerprint.Alg != "SHA-256" ||
		cp.SignatureAlgorithmRef != "target-1/ecdsa-sha384" || cp.SubjectPublicKeyRef != "target-1/certificate/public-key" || cp.CertificateFormat != "X.509" {
		t.Errorf("certificate: %+v", cp)
	}
	pk := byRef["target-1/certificate/public-key"].CryptoProperties
	if pk.AssetType != "related-crypto-material" || pk.RelatedCryptoMaterial.Type != "public-key" ||
		pk.RelatedCryptoMaterial.AlgorithmRef != "target-1/ecdsa-p-256" || pk.RelatedCryptoMaterial.Size != 256 || pk.RelatedCryptoMaterial.Fingerprint == nil {
		t.Errorf("public key: %+v", pk.RelatedCryptoMaterial)
	}

	if p := proto("target-2"); p.Version != "1.2" || len(relatedRefs(p, "algorithm")) != 2 || !slices.Equal(p.CipherSuites[0].TLSGroups, []string{"x25519"}) {
		t.Fatalf("classical tls: %+v", p)
	}
	if a := alg("target-2/x25519"); a.AlgorithmFamily != "ECDH" || a.EllipticCurve != "other/Curve25519" || *a.NISTQuantumSecurityLevel != 0 {
		t.Errorf("X25519 negotiated with a warning is still inventoried: %+v", a)
	}
	if a := alg("target-2/rsa-2048"); a.AlgorithmFamily != "" || a.ParameterSetIdentifier != "2048" {
		t.Errorf("an RSA key has no single signature family: %+v", a)
	}

	if p := proto("target-3"); p.Type != "ssh" || p.Version != "2.0" || len(relatedRefs(p, "algorithm")) != 4 || p.CipherSuites != nil {
		t.Fatalf("ssh: %+v", p)
	}
	if a := alg("target-3/ssh-ed25519"); a.AlgorithmFamily != "EdDSA" || a.EllipticCurve != "other/Ed25519" {
		t.Errorf("ssh-ed25519 host key: %+v", a)
	}
	if a := alg("target-3/ssh-mldsa44-ed25519"); a.AlgorithmFamily != "" || *a.NISTQuantumSecurityLevel != 2 {
		t.Errorf("a composite has no single family: %+v", a)
	}
	if a := alg("target-3/sntrup761x25519-sha512"); a.NISTQuantumSecurityLevel != nil || a.AlgorithmFamily != "" {
		t.Errorf("sntrup761 has no NIST category or CycloneDX family: %+v", a)
	}
	if p := proto("target-4"); p.Type != "other" || len(p.Related) != 0 {
		t.Fatalf("WireGuard has no CycloneDX protocol type: %+v", p)
	}
}

func TestCBOM16Model(t *testing.T) {
	doc, out := cbomRender(t, formatCBOM16, cbomScan())
	for _, field := range []string{"relatedCryptographicAssets", "algorithmFamily", "ellipticCurve", "tlsGroups", "tlsSignatureSchemes", "fingerprint", "serialNumber\": \"0B", `"quic"`} {
		if strings.Contains(out, field) {
			t.Errorf("1.6 output carries the 1.7 field %s", field)
		}
	}
	byRef := cbomIndex(t, doc)
	p := byRef["target-1"].CryptoProperties.ProtocolProperties
	want := []string{"target-1/x25519mlkem768", "target-1/mlkem768", "target-1/mldsa65", "target-1/ecdsa-p-256", "target-1/ecdsa-sha384", "target-1/certificate"}
	if !slices.Equal(p.CryptoRefArray, want) {
		t.Errorf("cryptoRefArray %v, want %v (QUIC stays on the TLS asset)", p.CryptoRefArray, want)
	}
	if len(p.CipherSuites) != 1 || p.CipherSuites[0].Name != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("cipher suite: %+v", p.CipherSuites)
	}
	if _, ok := byRef["target-1/quic"]; ok {
		t.Error("1.6 has no quic protocol type")
	}
	if c := byRef["target-1/certificate"].CryptoProperties.CertificateProperties; c == nil || c.SubjectPublicKeyRef == "" {
		t.Errorf("certificate: %+v", c)
	}
}

func TestCBOMLeafIsSanitized(t *testing.T) {
	reps := cbomScan()
	reps[0].TLS.Leaf.Subject = "CN=evil\x1b[31m\u202eexample\nforged"
	for _, format := range []string{formatCBOM, formatJSON} {
		var buf bytes.Buffer
		if err := render(&buf, format, "v1", reps, false); err != nil {
			t.Fatal(err)
		}
		if out := buf.String(); strings.Contains(out, "\x1b") || strings.ContainsRune(out, 0x202e) || strings.Contains(out, `\n`+"forged") || strings.Contains(out, `\u001b`) || strings.Contains(out, `\u202e`) {
			t.Errorf("%s: unsafe leaf subject reached output", format)
		}
	}
}

// cbomAllAlgorithms is one TLS report whose results name every algorithm the
// CBOM classifies, so the CI schema check sees every family, curve and OID.
func cbomAllAlgorithms() []*check.Report {
	names := []string{
		"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
		"mldsa44", "mldsa65", "mldsa87", "ssh-mldsa44-ed25519", "sntrup761x25519-sha512", "X25519Kyber768Draft00",
		"x25519", "secp256r1", "secp384r1", "secp521r1", "curve25519-sha256", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"ECDSA-P-224", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"Ed25519", "Ed448", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa", "RSA-2048", "RSA-4096",
	}
	for n := range slhdsaCBOM {
		names = append(names, n)
	}
	for n := range cbomCertSigs {
		names = append(names, n)
	}
	slices.Sort(names[len(names)-len(slhdsaCBOM)-len(cbomCertSigs):])
	r := check.New("tls", "all.example:443")
	for _, n := range names {
		r.Add(check.Result{ID: "TLS-X", Subject: n, Status: check.Pass, Evidence: check.EvidenceHandshake})
	}
	return []*check.Report{r}
}

func TestCBOMClassifiesEveryListedAlgorithm(t *testing.T) {
	r := cbomAllAlgorithms()[0]
	for _, res := range r.Results {
		if _, ok := cbomClassify(res.Subject); !ok {
			t.Errorf("%s is not classified", res.Subject)
		}
	}
	doc, _ := cbomRender(t, formatCBOM, cbomAllAlgorithms())
	if got := len(doc.Components) - 1; got != len(r.Results) {
		t.Errorf("%d algorithm assets for %d names", got, len(r.Results))
	}
}

// TestCBOMSample writes CBOM samples for the CI schema check: with
// PQPROBE_CBOM_OUT set, cbom17-*.json are validated against the official
// CycloneDX bom-1.7 schema and cbom16-*.json against bom-1.6 (see
// .github/workflows/ci.yml).
func TestCBOMSample(t *testing.T) {
	dir := os.Getenv("PQPROBE_CBOM_OUT")
	if dir == "" {
		t.Skip("PQPROBE_CBOM_OUT is not set")
	}
	samples := map[string][]*check.Report{"scan": cbomScan(), "sample": sampleReports(), "all": cbomAllAlgorithms(), "empty": nil}
	for prefix, format := range map[string]string{"cbom17-": formatCBOM, "cbom16-": formatCBOM16} {
		for name, reps := range samples {
			var buf bytes.Buffer
			if err := render(&buf, format, "v1", reps, false); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, prefix+name+".json"), buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Signatures enter the CBOM only when they were observed in use: a completed
// TLS handshake signed with ML-DSA, or an SSH host-key signature a confirming
// exchange verified. Advertised names and refusals stay out.
func TestCBOMObservedSignatures(t *testing.T) {
	observed := sshprobe.ObservedHostKeyMarker + "ssh-mldsa44-ed25519 signature over the exchange hash verified"
	for _, tc := range []struct {
		name string
		res  check.Result
		want []string
	}{
		{"tls ml-dsa handshake", check.Result{ID: "TLS-MLDSA", Status: check.Pass, Evidence: check.EvidenceHandshake,
			Detail: tlsprobe.MLDSAAuthPrefix + "mldsa87 (post-quantum signature); the CertificateVerify signature verified"}, []string{"mldsa87"}},
		{"tls ml-dsa refused", check.Result{ID: "TLS-MLDSA", Status: check.Info, Evidence: check.EvidenceAlert,
			Detail: "no ML-DSA certificate: the server refused a client that accepts only ML-DSA signatures"}, nil},
		{"tls leaf cert", check.Result{ID: "TLS-CERT", Status: check.Info, Evidence: check.EvidenceHandshake,
			Detail: tlsprobe.LeafKeyPrefix + "ECDSA-P-384, signature ECDSA-SHA384, chain 2 certs / 1500 bytes"}, []string{"ECDSA-P-384"}},
		{"tls missing cert", check.Result{ID: "TLS-CERT", Status: check.Info, Detail: "no certificate presented"}, nil},
		{"ssh confirmed kex and host key", check.Result{ID: "SSH-KEX-CONFIRMED", Subject: "mlkem768x25519-sha256", Status: check.Pass, Evidence: check.EvidenceHandshake,
			Detail: sshprobe.ConfirmedSigPrefix + "rsa-sha2-256 signature over the exchange hash verified (1120-byte server value)"}, []string{"mlkem768x25519-sha256", "rsa-sha2-256"}},
		{"ssh host key observed", check.Result{ID: "SSH-HOSTKEY-PQ", Status: check.Pass, Evidence: check.EvidenceHandshake,
			Detail: "ssh-mldsa44-ed25519; derived note" + observed}, []string{"ssh-mldsa44-ed25519"}},
		{"ssh host key advertised only", check.Result{ID: "SSH-HOSTKEY-PQ", Status: check.Pass,
			Detail: "ssh-mldsa44-ed25519; a stock OpenSSH 10.6+ client still picks ssh-ed25519"}, nil},
		{"ssh experimental name observed", check.Result{ID: "SSH-HOSTKEY-PQ", Status: check.Warn, Evidence: check.EvidenceHandshake,
			Detail: "ssh-mldsa44-ed25519@openssh.com is the experimental pre-10.6 name; regenerate with OpenSSH >= 10.6 (ssh-mldsa44-ed25519)" +
				sshprobe.ObservedHostKeyMarker + "ssh-mldsa44-ed25519@openssh.com signature over the exchange hash verified"}, []string{"ssh-mldsa44-ed25519@openssh.com"}},
		{"ssh experimental name advertised only", check.Result{ID: "SSH-HOSTKEY-PQ", Status: check.Warn,
			Detail: "ssh-mldsa44-ed25519@openssh.com is the experimental pre-10.6 name; regenerate with OpenSSH >= 10.6 (ssh-mldsa44-ed25519)"}, nil},
	} {
		if got := cbomObserved(tc.res); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	for name, want := range map[string]cbomAlgo{
		"mldsa44":                {primitive: "signature", param: "44", level: 2, oid: "2.16.840.1.101.3.4.3.17", family: "ML-DSA"},
		"ML-DSA-65":              {primitive: "signature", param: "65", level: 3, oid: "2.16.840.1.101.3.4.3.18", family: "ML-DSA"},
		"mldsa87":                {primitive: "signature", param: "87", level: 5, oid: "2.16.840.1.101.3.4.3.19", family: "ML-DSA"},
		"ssh-mldsa44-ed25519":    {primitive: "signature", param: "44", level: 2},
		"slhdsa_sha2_128s":       {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.20", family: "SLH-DSA"},
		"SLH-DSA-SHA2-128s":      {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.20", family: "SLH-DSA"},
		"slhdsa_shake_256f":      {primitive: "signature", param: "256f", level: 5, oid: "2.16.840.1.101.3.4.3.31", family: "SLH-DSA"},
		"MLKEM768":               {primitive: "kem", param: "768", level: 3, oid: "2.16.840.1.101.3.4.4.2", family: "ML-KEM"},
		"X25519MLKEM768":         {primitive: "kem", param: "768", level: 3},
		"x25519":                 {primitive: "key-agree", oid: "1.3.101.110", family: "ECDH", curve: "other/Curve25519"},
		"secp384r1":              {primitive: "key-agree", oid: "1.3.132.0.34", family: "ECDH", curve: "nist/P-384"},
		"ECDSA-P-256":            {primitive: "signature", param: "P-256", oid: "1.2.840.10045.3.1.7", family: "ECDSA", curve: "nist/P-256"},
		"ECDSA-P-384":            {primitive: "signature", param: "P-384", oid: "1.3.132.0.34", family: "ECDSA", curve: "nist/P-384"},
		"RSA-2048":               {primitive: "signature", param: "2048", oid: "1.2.840.113549.1.1.1"},
		"Ed25519":                {primitive: "signature", oid: "1.3.101.112", family: "EdDSA", curve: "other/Ed25519"},
		"ssh-ed25519":            {primitive: "signature", oid: "1.3.101.112", family: "EdDSA", curve: "other/Ed25519"},
		"Ed448":                  {primitive: "signature", oid: "1.3.101.113", family: "EdDSA", curve: "other/Ed448"},
		"ecdsa-sha2-nistp256":    {primitive: "signature", param: "P-256", oid: "1.2.840.10045.4.3.2", family: "ECDSA", curve: "nist/P-256"},
		"rsa-sha2-256":           {primitive: "signature", oid: "1.2.840.113549.1.1.11", family: "RSASSA-PKCS1"},
		"rsa-sha2-512":           {primitive: "signature", oid: "1.2.840.113549.1.1.13", family: "RSASSA-PKCS1"},
		"SHA256-RSA":             {primitive: "signature", oid: "1.2.840.113549.1.1.11", family: "RSASSA-PKCS1"},
		"SHA384-RSAPSS":          {primitive: "signature", oid: "1.2.840.113549.1.1.10", family: "RSASSA-PSS"},
		"ECDSA-SHA256":           {primitive: "signature", oid: "1.2.840.10045.4.3.2", family: "ECDSA"},
		"sntrup761x25519-sha512": {primitive: "kem", level: -1},
	} {
		if got, ok := cbomClassify(name); !ok || got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if cbomKey("ML-DSA-65") != cbomKey("mldsa65") {
		t.Errorf("ML-DSA-65 and mldsa65 should collapse to the same CBOM key")
	}
}
