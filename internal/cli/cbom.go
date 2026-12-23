package cli

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

// --format cbom writes a CycloneDX Cryptography Bill of Materials, version 1.7
// unless --cbom-version 1.6 asks for the older schema. Each report is a
// protocol asset; every algorithm the report observed in use is an algorithm
// asset linked from it; a served TLS leaf is a certificate asset with its
// public key and signature algorithm; QUIC gets a protocol asset of its own.
// Only what pqprobe saw work goes in (passing results, the group a default
// client negotiated, a served certificate, a verified signature); names that
// were only advertised do not. CI validates the output against the official
// bom-1.7 and bom-1.6 JSON schemas.

// CycloneDX versions --cbom-version accepts.
const (
	cbomSpec17 = "1.7"
	cbomSpec16 = "1.6"
)

type cbomDoc struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cbomMetadata    `json:"metadata"`
	Components   []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     cbomTools `json:"tools"`
}

type cbomTools struct {
	Components []cbomToolComponent `json:"components"`
}

type cbomToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cbomComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties *cbomCryptoProps `json:"cryptoProperties,omitempty"`
	Properties       []cbomProperty   `json:"properties,omitempty"`
}

type cbomCryptoProps struct {
	AssetType             string          `json:"assetType"`
	AlgorithmProperties   *cbomAlgoProps  `json:"algorithmProperties,omitempty"`
	CertificateProperties *cbomCertProps  `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterial *cbomRCMProps   `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties    *cbomProtoProps `json:"protocolProperties,omitempty"`
	OID                   string          `json:"oid,omitempty"`
}

type cbomAlgoProps struct {
	Primitive                string `json:"primitive,omitempty"`
	AlgorithmFamily          string `json:"algorithmFamily,omitempty"` // 1.7
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string `json:"ellipticCurve,omitempty"` // 1.7
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cbomCertProps struct {
	SerialNumber          string    `json:"serialNumber,omitempty"` // 1.7
	SubjectName           string    `json:"subjectName,omitempty"`
	IssuerName            string    `json:"issuerName,omitempty"`
	NotValidBefore        string    `json:"notValidBefore,omitempty"`
	NotValidAfter         string    `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string    `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string    `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string    `json:"certificateFormat,omitempty"`
	Fingerprint           *cbomHash `json:"fingerprint,omitempty"` // 1.7
}

type cbomRCMProps struct {
	Type         string    `json:"type"`
	AlgorithmRef string    `json:"algorithmRef,omitempty"`
	Size         int       `json:"size,omitempty"`
	Fingerprint  *cbomHash `json:"fingerprint,omitempty"` // 1.7
}

type cbomHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cbomProtoProps struct {
	Type           string            `json:"type,omitempty"`
	Version        string            `json:"version,omitempty"`
	CipherSuites   []cbomCipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string          `json:"cryptoRefArray,omitempty"`             // 1.6; deprecated in 1.7
	Related        []cbomRelated     `json:"relatedCryptographicAssets,omitempty"` // 1.7
}

type cbomCipherSuite struct {
	Name                string   `json:"name,omitempty"`
	Identifiers         []string `json:"identifiers,omitempty"`
	TLSGroups           []string `json:"tlsGroups,omitempty"`           // 1.7
	TLSSignatureSchemes []string `json:"tlsSignatureSchemes,omitempty"` // 1.7
}

type cbomRelated struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func cbomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// cbomAlgo is what the CBOM says about one algorithm. level is the NIST
// security category of FIPS 203/204/205 (ML-KEM-512 1, -768 3, -1024 5;
// ML-DSA-44 2, -65 3, -87 5; SLH-DSA-128 1, -192 3, -256 5), 0 for a
// classical algorithm a quantum computer breaks, and -1 where NIST assigned
// none (sntrup761, the Kyber draft), in which case the field is left out.
// family and curve are CycloneDX 1.7 identifiers from cryptography-defs; they
// are empty where the spec has none (hybrids, composites, sntrup761, the Kyber
// draft, an RSA key that may sign with PKCS #1 v1.5 or PSS).
type cbomAlgo struct {
	primitive string
	param     string
	level     int
	oid       string
	family    string
	curve     string
}

var slhdsaCBOM = map[string]cbomAlgo{
	"slhdsa_sha2_128s":  {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.20", family: "SLH-DSA"},
	"slhdsa_sha2_128f":  {primitive: "signature", param: "128f", level: 1, oid: "2.16.840.1.101.3.4.3.21", family: "SLH-DSA"},
	"slhdsa_sha2_192s":  {primitive: "signature", param: "192s", level: 3, oid: "2.16.840.1.101.3.4.3.22", family: "SLH-DSA"},
	"slhdsa_sha2_192f":  {primitive: "signature", param: "192f", level: 3, oid: "2.16.840.1.101.3.4.3.23", family: "SLH-DSA"},
	"slhdsa_sha2_256s":  {primitive: "signature", param: "256s", level: 5, oid: "2.16.840.1.101.3.4.3.24", family: "SLH-DSA"},
	"slhdsa_sha2_256f":  {primitive: "signature", param: "256f", level: 5, oid: "2.16.840.1.101.3.4.3.25", family: "SLH-DSA"},
	"slhdsa_shake_128s": {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.26", family: "SLH-DSA"},
	"slhdsa_shake_128f": {primitive: "signature", param: "128f", level: 1, oid: "2.16.840.1.101.3.4.3.27", family: "SLH-DSA"},
	"slhdsa_shake_192s": {primitive: "signature", param: "192s", level: 3, oid: "2.16.840.1.101.3.4.3.28", family: "SLH-DSA"},
	"slhdsa_shake_192f": {primitive: "signature", param: "192f", level: 3, oid: "2.16.840.1.101.3.4.3.29", family: "SLH-DSA"},
	"slhdsa_shake_256s": {primitive: "signature", param: "256s", level: 5, oid: "2.16.840.1.101.3.4.3.30", family: "SLH-DSA"},
	"slhdsa_shake_256f": {primitive: "signature", param: "256f", level: 5, oid: "2.16.840.1.101.3.4.3.31", family: "SLH-DSA"},
}

// cbomCertSigs are the certificate signature algorithms, as crypto/x509 names
// them (ECDSA-SHA256, SHA256-RSA, ...), lower-cased. ML-DSA, SLH-DSA, Ed25519
// and Ed448 signatures share their key's name and are classified with it.
var cbomCertSigs = map[string]cbomAlgo{
	"ecdsa-sha1":    {primitive: "signature", oid: "1.2.840.10045.4.1", family: "ECDSA"},
	"ecdsa-sha256":  {primitive: "signature", oid: "1.2.840.10045.4.3.2", family: "ECDSA"},
	"ecdsa-sha384":  {primitive: "signature", oid: "1.2.840.10045.4.3.3", family: "ECDSA"},
	"ecdsa-sha512":  {primitive: "signature", oid: "1.2.840.10045.4.3.4", family: "ECDSA"},
	"md5-rsa":       {primitive: "signature", oid: "1.2.840.113549.1.1.4", family: "RSASSA-PKCS1"},
	"sha1-rsa":      {primitive: "signature", oid: "1.2.840.113549.1.1.5", family: "RSASSA-PKCS1"},
	"sha256-rsa":    {primitive: "signature", oid: "1.2.840.113549.1.1.11", family: "RSASSA-PKCS1"},
	"sha384-rsa":    {primitive: "signature", oid: "1.2.840.113549.1.1.12", family: "RSASSA-PKCS1"},
	"sha512-rsa":    {primitive: "signature", oid: "1.2.840.113549.1.1.13", family: "RSASSA-PKCS1"},
	"sha256-rsapss": {primitive: "signature", oid: "1.2.840.113549.1.1.10", family: "RSASSA-PSS"},
	"sha384-rsapss": {primitive: "signature", oid: "1.2.840.113549.1.1.10", family: "RSASSA-PSS"},
	"sha512-rsapss": {primitive: "signature", oid: "1.2.840.113549.1.1.10", family: "RSASSA-PSS"},
	"dsa-sha1":      {primitive: "signature", oid: "1.2.840.10040.4.3", family: "DSA"},
	"dsa-sha256":    {primitive: "signature", oid: "2.16.840.1.101.3.4.3.2", family: "DSA"},
}

// cbomTLSGroups maps an algorithm key to its IANA TLS group name, for the
// tlsGroups of a CycloneDX 1.7 cipher suite.
var cbomTLSGroups = map[string]string{
	"x25519": "x25519", "secp256r1": "secp256r1", "secp384r1": "secp384r1", "secp521r1": "secp521r1",
	"x25519mlkem768": "X25519MLKEM768", "secp256r1mlkem768": "SecP256r1MLKEM768", "secp384r1mlkem1024": "SecP384r1MLKEM1024",
	"mlkem512": "MLKEM512", "mlkem768": "MLKEM768", "mlkem1024": "MLKEM1024",
}

// cbomKey normalizes an algorithm name so spelling differences across probes
// (such as "mldsa65" from TLS-MLDSA and "ML-DSA-65" from TLS-CERT) collapse
// into one CBOM component.
func cbomKey(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	switch s {
	case "ml-dsa-44":
		return "mldsa44"
	case "ml-dsa-65":
		return "mldsa65"
	case "ml-dsa-87":
		return "mldsa87"
	}
	if strings.HasPrefix(s, "slh-dsa-") {
		return "slhdsa_" + strings.ReplaceAll(strings.TrimPrefix(s, "slh-dsa-"), "-", "_")
	}
	return s
}

// cbomClassify maps an algorithm name from a result to its CBOM facts. The
// ML-KEM and ML-DSA cases come first: hybrid/composite names also contain the
// classical curve's name.
func cbomClassify(name string) (cbomAlgo, bool) {
	s := cbomKey(name)
	pure := func(n string) bool { return s == n || s == strings.ReplaceAll(n, "mlkem", "ml-kem-") }
	if a, ok := slhdsaCBOM[s]; ok {
		return a, true
	}
	if a, ok := cbomCertSigs[s]; ok {
		return a, true
	}
	mlkem := func(param string, level int, oid string) cbomAlgo {
		a := cbomAlgo{primitive: "kem", param: param, level: level}
		if pure("mlkem" + param) {
			a.oid, a.family = oid, "ML-KEM"
		}
		return a
	}
	mldsa := func(param string, level int, oid string) cbomAlgo {
		a := cbomAlgo{primitive: "signature", param: param, level: level}
		if s == "mldsa"+param {
			a.oid, a.family = oid, "ML-DSA"
		}
		return a
	}
	ecdh := func(curve, oid string) cbomAlgo {
		return cbomAlgo{primitive: "key-agree", oid: oid, family: "ECDH", curve: curve}
	}
	ecdsa := func(param, oid string) cbomAlgo {
		return cbomAlgo{primitive: "signature", param: param, oid: oid, family: "ECDSA", curve: "nist/" + param}
	}
	switch {
	case s == "":
		return cbomAlgo{}, false
	case strings.Contains(s, "mlkem1024") || strings.Contains(s, "ml-kem-1024"):
		return mlkem("1024", 5, "2.16.840.1.101.3.4.4.3"), true
	case strings.Contains(s, "mlkem768") || strings.Contains(s, "ml-kem-768"):
		return mlkem("768", 3, "2.16.840.1.101.3.4.4.2"), true
	case strings.Contains(s, "mlkem512") || strings.Contains(s, "ml-kem-512"):
		return mlkem("512", 1, "2.16.840.1.101.3.4.4.1"), true
	case strings.Contains(s, "mldsa87") || strings.Contains(s, "ml-dsa-87"):
		return mldsa("87", 5, "2.16.840.1.101.3.4.3.19"), true
	case strings.Contains(s, "mldsa65") || strings.Contains(s, "ml-dsa-65"):
		return mldsa("65", 3, "2.16.840.1.101.3.4.3.18"), true
	case strings.Contains(s, "mldsa44") || strings.Contains(s, "ml-dsa-44"):
		return mldsa("44", 2, "2.16.840.1.101.3.4.3.17"), true
	case strings.Contains(s, "sntrup761"), strings.Contains(s, "kyber768"):
		return cbomAlgo{primitive: "kem", level: -1}, true
	case s == "x25519" || strings.HasPrefix(s, "curve25519-sha256"):
		return ecdh("other/Curve25519", "1.3.101.110"), true
	case s == "secp256r1" || s == "p-256" || s == "ecdh-sha2-nistp256":
		return ecdh("nist/P-256", "1.2.840.10045.3.1.7"), true
	case s == "secp384r1" || s == "p-384" || s == "ecdh-sha2-nistp384":
		return ecdh("nist/P-384", "1.3.132.0.34"), true
	case s == "secp521r1" || s == "p-521" || s == "ecdh-sha2-nistp521":
		return ecdh("nist/P-521", "1.3.132.0.35"), true
	case s == "ecdsa-p-224":
		return ecdsa("P-224", "1.3.132.0.33"), true
	case s == "ecdsa-p-256":
		return ecdsa("P-256", "1.2.840.10045.3.1.7"), true
	case s == "ecdsa-p-384":
		return ecdsa("P-384", "1.3.132.0.34"), true
	case s == "ecdsa-p-521":
		return ecdsa("P-521", "1.3.132.0.35"), true
	case s == "ecdsa-sha2-nistp256":
		return ecdsa("P-256", "1.2.840.10045.4.3.2"), true
	case s == "ecdsa-sha2-nistp384":
		return ecdsa("P-384", "1.2.840.10045.4.3.3"), true
	case s == "ecdsa-sha2-nistp521":
		return ecdsa("P-521", "1.2.840.10045.4.3.4"), true
	case s == "ed25519" || s == "ssh-ed25519":
		return cbomAlgo{primitive: "signature", oid: "1.3.101.112", family: "EdDSA", curve: "other/Ed25519"}, true
	case s == "ed448":
		return cbomAlgo{primitive: "signature", oid: "1.3.101.113", family: "EdDSA", curve: "other/Ed448"}, true
	case s == "rsa-sha2-256":
		return cbomAlgo{primitive: "signature", oid: "1.2.840.113549.1.1.11", family: "RSASSA-PKCS1"}, true
	case s == "rsa-sha2-512":
		return cbomAlgo{primitive: "signature", oid: "1.2.840.113549.1.1.13", family: "RSASSA-PKCS1"}, true
	case s == "ssh-rsa":
		return cbomAlgo{primitive: "signature", oid: "1.2.840.113549.1.1.5", family: "RSASSA-PKCS1"}, true
	case strings.HasPrefix(s, "rsa-"):
		if after := strings.TrimPrefix(s, "rsa-"); after != "" {
			if bits, err := strconv.Atoi(after); err == nil && bits > 0 {
				return cbomAlgo{primitive: "signature", param: after, oid: "1.2.840.113549.1.1.1"}, true
			}
		}
	}
	return cbomAlgo{}, false
}

// cbomObserved returns the algorithms a result shows in use: a passing
// result, the group a default client negotiated whatever its rating, the leaf
// certificate key served in a completed TLS handshake, or a signature seen in
// a completed exchange (TLS-MLDSA, SSH-HOSTKEY-PQ, or the verified host-key
// signature of SSH-KEX-CONFIRMED).
func cbomObserved(res check.Result) []string {
	// What a default client got, the leaf certificate served, and a host key
	// whose signature a confirming exchange verified are in use whatever their
	// status (a warning about a classical pick, an informational cert summary,
	// or a pre-10.6 experimental host-key name).
	inUse := (res.ID == "TLS-KEX-NEGOTIATED" && res.Status != check.Unknown) ||
		(res.ID == "IKE-KE-NEGOTIATED" && res.Status != check.Unknown) ||
		(res.ID == "TLS-CERT" && res.Status == check.Info) ||
		(res.ID == "SSH-HOSTKEY-PQ" && res.Evidence == check.EvidenceHandshake)
	if res.Status != check.Pass && !inUse {
		return nil
	}
	var out []string
	if res.Subject != "" {
		if _, ok := cbomClassify(res.Subject); ok {
			out = append(out, res.Subject)
		}
	}
	first := func(s string) {
		if f := strings.Fields(s); len(f) > 0 {
			if alg := strings.TrimRight(f[0], ",;"); alg != "" {
				if _, ok := cbomClassify(alg); ok {
					out = append(out, alg)
				}
			}
		}
	}
	fixed := map[string]string{
		"TLS-KEX-X25519MLKEM768": "X25519MLKEM768", "TLS-QUIC-PQ": "X25519MLKEM768",
		"TLS-KEX-SECP256R1MLKEM768": "SecP256r1MLKEM768", "TLS-KEX-SECP384R1MLKEM1024": "SecP384r1MLKEM1024",
		"TLS-PURE-MLKEM768": "MLKEM768", "TLS-PURE-MLKEM1024": "MLKEM1024", "TLS-PURE-MLKEM512": "MLKEM512",
	}
	switch res.ID {
	case "TLS-KEX-X25519MLKEM768", "TLS-QUIC-PQ", "TLS-KEX-SECP256R1MLKEM768", "TLS-KEX-SECP384R1MLKEM1024",
		"TLS-PURE-MLKEM768", "TLS-PURE-MLKEM1024", "TLS-PURE-MLKEM512":
		if len(out) == 0 {
			out = append(out, fixed[res.ID])
		}
	case "TLS-KEX-NEGOTIATED":
		if len(out) == 0 {
			first(res.Detail)
		}
	case "IKE-KE-NEGOTIATED", "IKE-KE-HYBRID", "IKE-PURE-MLKEM":
		out = append(out, ikeAlgs(res.Detail)...)
	case "TLS-CERT":
		if after, ok := strings.CutPrefix(res.Detail, tlsprobe.LeafKeyPrefix); ok {
			first(after)
		}
	case "TLS-MLDSA":
		// A completed handshake signed with a post-quantum signature scheme.
		if after, ok := strings.CutPrefix(res.Detail, tlsprobe.MLDSAAuthPrefix); ok {
			first(after)
		}
	case "SSH-KEX-CONFIRMED":
		// A confirming exchange that verified the server's host-key signature
		// proves both the key-exchange method (Subject) and that host-key
		// signature algorithm are in use.
		if res.Status == check.Pass && res.Evidence == check.EvidenceHandshake {
			if after, ok := strings.CutPrefix(res.Detail, sshprobe.ConfirmedSigPrefix); ok {
				first(after)
			}
		}
	case "SSH-HOSTKEY-PQ":
		// Only when a confirming exchange verified the host key's signature;
		// advertised-only host keys stay out of the CBOM.
		if res.Evidence == check.EvidenceHandshake {
			if _, after, ok := strings.Cut(res.Detail, sshprobe.ObservedHostKeyMarker); ok {
				first(after)
			}
		}
	}
	return out
}

// cbomProtocol maps a report's service to the CycloneDX protocol type, which
// is an enum: WireGuard, Tailscale and local versions have no type of their
// own and are "other" (the service is kept in pqprobe:service).
func cbomProtocol(service string) (typ, version string) {
	switch service {
	case "tls":
		return "tls", ""
	case "ssh", "ssh-client", "sshd-config":
		return "ssh", "2.0"
	case "ike":
		return "ike", "2.0"
	}
	return "other", ""
}

// evidenceRank orders evidence strongest first, as docs/tls.md lists it.
var evidenceRank = map[string]int{
	check.EvidenceHandshake: 1, check.EvidenceKeyShare: 2, check.EvidenceHRR: 3, check.EvidenceAdvertised: 4,
}

func stronger(a, b string) bool {
	rank := func(e string) int {
		if r, ok := evidenceRank[e]; ok {
			return r
		}
		return 99
	}
	return rank(a) < rank(b)
}

func addProp(props *[]cbomProperty, name, val string) {
	if val != "" {
		*props = append(*props, cbomProperty{Name: name, Value: val})
	}
}

// cbomSeen is one algorithm of one report: the checks that showed it, the
// strongest evidence among them, and whether it was seen over TCP (TLS, SSH)
// or over QUIC.
type cbomSeen struct {
	name, evidence string
	checks         []string
	tcp, quic      bool
}

// cbomAlgComponent is the algorithm asset of one seen algorithm.
func cbomAlgComponent(target, aref string, a *cbomSeen, v17 bool) cbomComponent {
	info, _ := cbomClassify(a.name)
	ap := &cbomAlgoProps{Primitive: info.primitive, ParameterSetIdentifier: info.param}
	if v17 {
		ap.AlgorithmFamily, ap.EllipticCurve = info.family, info.curve
	}
	if info.level >= 0 {
		lvl := info.level
		ap.NISTQuantumSecurityLevel = &lvl
	}
	var props []cbomProperty
	addProp(&props, "pqprobe:target", target)
	addProp(&props, "pqprobe:checks", strings.Join(a.checks, ","))
	addProp(&props, "pqprobe:evidence", a.evidence)
	return cbomComponent{
		Type: "cryptographic-asset", BOMRef: aref, Name: a.name,
		CryptoProperties: &cbomCryptoProps{AssetType: "algorithm", AlgorithmProperties: ap, OID: info.oid},
		Properties:       props,
	}
}

// cbomLink adds a reference from a protocol: relatedCryptographicAssets in
// 1.7, cryptoRefArray in 1.6.
func cbomLink(pp *cbomProtoProps, v17 bool, typ, ref string) {
	if v17 {
		pp.Related = append(pp.Related, cbomRelated{Type: typ, Ref: ref})
	} else {
		pp.CryptoRefArray = append(pp.CryptoRefArray, ref)
	}
}

// cbomReport turns one report into its components: the protocol, a QUIC
// protocol when QUIC was seen (1.7), the algorithms, and the served leaf
// certificate with its public key.
func cbomReport(r *check.Report, ref string, v17 bool) []cbomComponent {
	ptype, pversion := cbomProtocol(r.Service)
	if t := r.Find("TLS-13"); r.Service == "tls" && t != nil {
		switch {
		case t.Status == check.Pass:
			pversion = "1.3"
		case t.Status == check.Fail && t.Detail == tlsprobe.TLS12OnlyDetail:
			pversion = "1.2"
		}
	}
	var props []cbomProperty
	addProp(&props, "pqprobe:service", r.Service)
	addProp(&props, "pqprobe:target", r.Target)
	addProp(&props, "pqprobe:ip", r.IP)
	addProp(&props, "pqprobe:starttls", r.StartTLS)
	addProp(&props, "pqprobe:posture", string(r.Posture))
	addProp(&props, "pqprobe:auth", r.Auth)
	addProp(&props, "pqprobe:mode", r.Mode)
	addProp(&props, "pqprobe:fallback", r.Fallback)
	if r.Score != nil {
		addProp(&props, "pqprobe:score", strconv.Itoa(r.Score.Total))
		addProp(&props, "pqprobe:grade", r.Score.Grade)
	}

	var order []string
	algs := map[string]*cbomSeen{}
	add := func(name, id, evidence string, quic bool) {
		key := cbomKey(name)
		a := algs[key]
		if a == nil {
			a = &cbomSeen{name: name, evidence: evidence}
			algs[key] = a
			order = append(order, key)
		} else if stronger(evidence, a.evidence) {
			a.evidence = evidence
		}
		if !slices.Contains(a.checks, id) {
			a.checks = append(a.checks, id)
		}
		if quic {
			a.quic = true
		} else {
			a.tcp = true
		}
	}
	for _, res := range r.Results {
		for _, name := range cbomObserved(res) {
			// 1.6 has no QUIC protocol type: QUIC findings stay on the TLS asset.
			add(name, res.ID, res.Evidence, v17 && res.ID == "TLS-QUIC-PQ")
		}
	}
	var leaf *check.Leaf
	if r.TLS != nil {
		leaf = r.TLS.Leaf
	}
	var keyRef, sigRef string
	if leaf != nil {
		if _, ok := cbomClassify(leaf.KeyAlg); ok {
			add(leaf.KeyAlg, "TLS-CERT", check.EvidenceHandshake, false)
			keyRef = ref + "/" + cbomKey(leaf.KeyAlg)
		}
		if _, ok := cbomClassify(leaf.SigAlg); ok {
			add(leaf.SigAlg, "TLS-CERT", check.EvidenceHandshake, false)
			sigRef = ref + "/" + cbomKey(leaf.SigAlg)
		}
	}

	pp := &cbomProtoProps{Type: ptype, Version: pversion}
	qp := &cbomProtoProps{Type: "quic", Version: "1"}
	var groups, quicGroups, schemes []string
	var algComps []cbomComponent
	for _, key := range order {
		a := algs[key]
		aref := ref + "/" + key
		g, isGroup := cbomTLSGroups[key]
		if a.tcp {
			cbomLink(pp, v17, "algorithm", aref)
			if r.Service == "tls" && isGroup {
				groups = append(groups, g)
			}
			if slices.Contains(a.checks, "TLS-MLDSA") && (strings.HasPrefix(key, "mldsa") || strings.HasPrefix(key, "slhdsa_")) {
				schemes = append(schemes, key) // IANA names: mldsa65, slhdsa_sha2_128s
			}
		}
		if a.quic {
			cbomLink(qp, v17, "algorithm", aref)
			if isGroup {
				quicGroups = append(quicGroups, g)
			}
		}
		algComps = append(algComps, cbomAlgComponent(r.Target, aref, a, v17))
	}
	if r.Service == "tls" {
		var cs cbomCipherSuite
		if r.TLS != nil && r.TLS.CipherSuite != "" {
			cs.Name = r.TLS.CipherSuite
			if r.TLS.CipherSuiteID != "" {
				cs.Identifiers = []string{r.TLS.CipherSuiteID}
			}
		}
		if v17 {
			cs.TLSGroups, cs.TLSSignatureSchemes = groups, schemes
		}
		if cs.Name != "" || len(cs.TLSGroups) > 0 || len(cs.TLSSignatureSchemes) > 0 {
			pp.CipherSuites = []cbomCipherSuite{cs}
		}
	}

	var certComps []cbomComponent
	if leaf != nil {
		certRef := ref + "/certificate"
		pkRef := certRef + "/public-key"
		cp := &cbomCertProps{
			SubjectName: leaf.Subject, IssuerName: leaf.Issuer,
			NotValidBefore: leaf.NotBefore, NotValidAfter: leaf.NotAfter,
			SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: pkRef, CertificateFormat: "X.509",
		}
		if v17 {
			cp.SerialNumber = leaf.Serial
			if leaf.SHA256 != "" {
				cp.Fingerprint = &cbomHash{Alg: "SHA-256", Content: leaf.SHA256}
			}
		}
		name := leaf.Subject
		if name == "" {
			name = "leaf certificate"
		}
		var cprops []cbomProperty
		addProp(&cprops, "pqprobe:target", r.Target)
		addProp(&cprops, "pqprobe:checks", "TLS-CERT")
		addProp(&cprops, "pqprobe:evidence", check.EvidenceHandshake)
		certComps = append(certComps, cbomComponent{
			Type: "cryptographic-asset", BOMRef: certRef, Name: name,
			CryptoProperties: &cbomCryptoProps{AssetType: "certificate", CertificateProperties: cp},
			Properties:       cprops,
		})
		rp := &cbomRCMProps{Type: "public-key", AlgorithmRef: keyRef, Size: leaf.KeyBits}
		if v17 && leaf.SPKISHA256 != "" {
			rp.Fingerprint = &cbomHash{Alg: "SHA-256", Content: leaf.SPKISHA256}
		}
		pkName := strings.TrimSpace(leaf.KeyAlg + " public key")
		certComps = append(certComps, cbomComponent{
			Type: "cryptographic-asset", BOMRef: pkRef, Name: pkName,
			CryptoProperties: &cbomCryptoProps{AssetType: "related-crypto-material", RelatedCryptoMaterial: rp},
			Properties:       []cbomProperty{{Name: "pqprobe:target", Value: r.Target}},
		})
		cbomLink(pp, v17, "certificate", certRef)
	}

	out := []cbomComponent{{
		Type: "cryptographic-asset", BOMRef: ref, Name: r.Target,
		CryptoProperties: &cbomCryptoProps{AssetType: "protocol", ProtocolProperties: pp},
		Properties:       props,
	}}
	if len(qp.Related) > 0 {
		if len(quicGroups) > 0 {
			qp.CipherSuites = []cbomCipherSuite{{TLSGroups: quicGroups}}
		}
		var qprops []cbomProperty
		addProp(&qprops, "pqprobe:service", "quic")
		addProp(&qprops, "pqprobe:target", r.Target)
		out = append(out, cbomComponent{
			Type: "cryptographic-asset", BOMRef: ref + "/quic", Name: r.Target + " (QUIC)",
			CryptoProperties: &cbomCryptoProps{AssetType: "protocol", ProtocolProperties: qp},
			Properties:       qprops,
		})
	}
	out = append(out, algComps...)
	return append(out, certComps...)
}

func writeCBOM(w io.Writer, version, spec string, reps []*check.Report) error {
	v17 := spec != cbomSpec16
	comps := make([]cbomComponent, 0, len(reps)*2)
	for i, r := range reps {
		comps = append(comps, cbomReport(r, fmt.Sprintf("target-%d", i+1), v17)...)
	}
	specVersion := cbomSpec17
	if !v17 {
		specVersion = cbomSpec16
	}
	doc := cbomDoc{
		BOMFormat: "CycloneDX", SpecVersion: specVersion, SerialNumber: cbomUUID(), Version: 1,
		Metadata: cbomMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     cbomTools{Components: []cbomToolComponent{{Type: "application", Name: "pqprobe", Version: version}}},
		},
		Components: comps,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// ikeNames maps IKEv2 key-exchange names to the names cbomClassify knows.
var ikeNames = map[string]string{"curve25519": "x25519", "ecp256": "secp256r1", "ecp384": "secp384r1", "ecp521": "secp521r1"}

// ikeAlgs reads the key-exchange methods an IKE result names ("KE ecp384",
// "ADDKE1 ML-KEM-1024", "selected ML-KEM-768"). MODP groups are left out:
// the CBOM has no classification for them.
func ikeAlgs(detail string) []string {
	var out []string
	f := strings.Fields(detail)
	for i := 0; i+1 < len(f); i++ {
		if f[i] != "KE" && !strings.HasPrefix(f[i], "ADDKE") && f[i] != "selected" {
			continue
		}
		name := strings.TrimRight(f[i+1], ",;")
		if n, ok := ikeNames[name]; ok {
			name = n
		}
		if _, ok := cbomClassify(name); ok && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}
