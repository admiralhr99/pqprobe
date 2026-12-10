package cli

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/sshprobe"
	"github.com/admiralhr99/pqprobe/internal/tlsprobe"
)

// --format cbom writes a CycloneDX 1.6 Cryptography Bill of Materials: one
// protocol asset per report and one algorithm asset per algorithm a report
// observed, linked through the protocol's cryptoRefArray. Only what pqprobe
// saw work goes in (passing results, and the group a default client
// negotiated); advertised-only names do not. The output is checked against
// the official bom-1.6 JSON schema in CI.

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
	AssetType           string          `json:"assetType"`
	AlgorithmProperties *cbomAlgoProps  `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *cbomProtoProps `json:"protocolProperties,omitempty"`
	OID                 string          `json:"oid,omitempty"`
}

type cbomAlgoProps struct {
	Primitive                string `json:"primitive,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cbomProtoProps struct {
	Type           string   `json:"type,omitempty"`
	Version        string   `json:"version,omitempty"`
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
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
type cbomAlgo struct {
	primitive string
	param     string
	level     int
	oid       string
}

var slhdsaCBOM = map[string]cbomAlgo{
	"slhdsa_sha2_128s":  {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.20"},
	"slhdsa_sha2_128f":  {primitive: "signature", param: "128f", level: 1, oid: "2.16.840.1.101.3.4.3.21"},
	"slhdsa_sha2_192s":  {primitive: "signature", param: "192s", level: 3, oid: "2.16.840.1.101.3.4.3.22"},
	"slhdsa_sha2_192f":  {primitive: "signature", param: "192f", level: 3, oid: "2.16.840.1.101.3.4.3.23"},
	"slhdsa_sha2_256s":  {primitive: "signature", param: "256s", level: 5, oid: "2.16.840.1.101.3.4.3.24"},
	"slhdsa_sha2_256f":  {primitive: "signature", param: "256f", level: 5, oid: "2.16.840.1.101.3.4.3.25"},
	"slhdsa_shake_128s": {primitive: "signature", param: "128s", level: 1, oid: "2.16.840.1.101.3.4.3.26"},
	"slhdsa_shake_128f": {primitive: "signature", param: "128f", level: 1, oid: "2.16.840.1.101.3.4.3.27"},
	"slhdsa_shake_192s": {primitive: "signature", param: "192s", level: 3, oid: "2.16.840.1.101.3.4.3.28"},
	"slhdsa_shake_192f": {primitive: "signature", param: "192f", level: 3, oid: "2.16.840.1.101.3.4.3.29"},
	"slhdsa_shake_256s": {primitive: "signature", param: "256s", level: 5, oid: "2.16.840.1.101.3.4.3.30"},
	"slhdsa_shake_256f": {primitive: "signature", param: "256f", level: 5, oid: "2.16.840.1.101.3.4.3.31"},
}

// cbomClassify maps an algorithm name from a result to its CBOM facts. The
// ML-KEM and ML-DSA cases come first: hybrid/composite names also contain the
// classical curve's name.
func cbomClassify(name string) (cbomAlgo, bool) {
	s := strings.ToLower(strings.TrimSpace(name))
	pure := func(n string) bool { return s == n || s == strings.ReplaceAll(n, "mlkem", "ml-kem-") }
	if a, ok := slhdsaCBOM[s]; ok {
		return a, true
	}
	switch {
	case s == "":
		return cbomAlgo{}, false
	case strings.Contains(s, "mlkem1024") || strings.Contains(s, "ml-kem-1024"):
		a := cbomAlgo{primitive: "kem", param: "1024", level: 5}
		if pure("mlkem1024") {
			a.oid = "2.16.840.1.101.3.4.4.3"
		}
		return a, true
	case strings.Contains(s, "mlkem768") || strings.Contains(s, "ml-kem-768"):
		a := cbomAlgo{primitive: "kem", param: "768", level: 3}
		if pure("mlkem768") {
			a.oid = "2.16.840.1.101.3.4.4.2"
		}
		return a, true
	case strings.Contains(s, "mlkem512") || strings.Contains(s, "ml-kem-512"):
		a := cbomAlgo{primitive: "kem", param: "512", level: 1}
		if pure("mlkem512") {
			a.oid = "2.16.840.1.101.3.4.4.1"
		}
		return a, true
	case strings.Contains(s, "mldsa87") || strings.Contains(s, "ml-dsa-87"):
		a := cbomAlgo{primitive: "signature", param: "87", level: 5}
		if s == "mldsa87" || s == "ml-dsa-87" {
			a.oid = "2.16.840.1.101.3.4.3.19"
		}
		return a, true
	case strings.Contains(s, "mldsa65") || strings.Contains(s, "ml-dsa-65"):
		a := cbomAlgo{primitive: "signature", param: "65", level: 3}
		if s == "mldsa65" || s == "ml-dsa-65" {
			a.oid = "2.16.840.1.101.3.4.3.18"
		}
		return a, true
	case strings.Contains(s, "mldsa44") || strings.Contains(s, "ml-dsa-44"):
		a := cbomAlgo{primitive: "signature", param: "44", level: 2}
		if s == "mldsa44" || s == "ml-dsa-44" {
			a.oid = "2.16.840.1.101.3.4.3.17"
		}
		return a, true
	case strings.Contains(s, "sntrup761"), strings.Contains(s, "kyber768"):
		return cbomAlgo{primitive: "kem", level: -1}, true
	case s == "x25519" || strings.HasPrefix(s, "curve25519-sha256"):
		return cbomAlgo{primitive: "key-agree", level: 0, oid: "1.3.101.110"}, true
	case s == "secp256r1" || s == "p-256" || s == "ecdh-sha2-nistp256":
		return cbomAlgo{primitive: "key-agree", level: 0, oid: "1.2.840.10045.3.1.7"}, true
	case s == "secp384r1" || s == "p-384" || s == "ecdh-sha2-nistp384":
		return cbomAlgo{primitive: "key-agree", level: 0, oid: "1.3.132.0.34"}, true
	case s == "secp521r1" || s == "p-521" || s == "ecdh-sha2-nistp521":
		return cbomAlgo{primitive: "key-agree", level: 0, oid: "1.3.132.0.35"}, true
	}
	return cbomAlgo{}, false
}

// cbomObserved returns the algorithm a result shows in use, if any: a passing
// result, the group a default client negotiated whatever its rating, or a
// post-quantum signature seen in a completed exchange (TLS-MLDSA, or an SSH
// host key whose signature a confirming exchange verified).
func cbomObserved(res check.Result) (string, bool) {
	// What a default client got, and a host key whose signature a confirming
	// exchange verified, are in use whatever their status (a warning about a
	// classical pick, or a pre-10.6 experimental host-key name).
	inUse := (res.ID == "TLS-KEX-NEGOTIATED" && res.Status != check.Unknown) ||
		(res.ID == "SSH-HOSTKEY-PQ" && res.Evidence == check.EvidenceHandshake)
	if res.Status != check.Pass && !inUse {
		return "", false
	}
	if res.Subject != "" {
		if _, ok := cbomClassify(res.Subject); ok {
			return res.Subject, true
		}
	}
	switch res.ID {
	case "TLS-KEX-X25519MLKEM768", "TLS-QUIC-PQ":
		return "X25519MLKEM768", true
	case "TLS-KEX-SECP256R1MLKEM768":
		return "SecP256r1MLKEM768", true
	case "TLS-KEX-SECP384R1MLKEM1024":
		return "SecP384r1MLKEM1024", true
	case "TLS-PURE-MLKEM768":
		return "MLKEM768", true
	case "TLS-PURE-MLKEM1024":
		return "MLKEM1024", true
	case "TLS-PURE-MLKEM512":
		return "MLKEM512", true
	case "TLS-KEX-NEGOTIATED":
		if f := strings.Fields(res.Detail); len(f) > 0 {
			if _, ok := cbomClassify(f[0]); ok {
				return f[0], true
			}
		}
	case "TLS-MLDSA":
		// A completed handshake signed with a post-quantum signature scheme.
		if after, ok := strings.CutPrefix(res.Detail, tlsprobe.MLDSAAuthPrefix); ok {
			if f := strings.Fields(after); len(f) > 0 {
				if _, ok := cbomClassify(f[0]); ok {
					return f[0], true
				}
			}
		}
	case "SSH-HOSTKEY-PQ":
		// Only when a confirming exchange verified the host key's signature;
		// advertised-only host keys stay out of the CBOM.
		if res.Evidence == check.EvidenceHandshake {
			if _, after, ok := strings.Cut(res.Detail, sshprobe.ObservedHostKeyMarker); ok {
				if f := strings.Fields(after); len(f) > 0 {
					if _, ok := cbomClassify(f[0]); ok {
						return f[0], true
					}
				}
			}
		}
	}
	return "", false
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

// cbomSeen is one algorithm of one report: the checks that showed it and the
// strongest evidence among them.
type cbomSeen struct {
	name, evidence string
	checks         []string
}

func writeCBOM(w io.Writer, version string, reps []*check.Report) error {
	comps := make([]cbomComponent, 0, len(reps)*2)
	for i, r := range reps {
		ref := fmt.Sprintf("target-%d", i+1)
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
		for _, res := range r.Results {
			name, ok := cbomObserved(res)
			if !ok {
				continue
			}
			key := strings.ToLower(name)
			a := algs[key]
			if a == nil {
				a = &cbomSeen{name: name, evidence: res.Evidence}
				algs[key] = a
				order = append(order, key)
			} else if stronger(res.Evidence, a.evidence) {
				a.evidence = res.Evidence
			}
			a.checks = append(a.checks, res.ID)
		}

		pp := &cbomProtoProps{Type: ptype, Version: pversion}
		comps = append(comps, cbomComponent{
			Type: "cryptographic-asset", BOMRef: ref, Name: r.Target,
			CryptoProperties: &cbomCryptoProps{AssetType: "protocol", ProtocolProperties: pp},
			Properties:       props,
		})
		for _, key := range order {
			a := algs[key]
			info, _ := cbomClassify(a.name)
			aref := ref + "/" + key
			pp.CryptoRefArray = append(pp.CryptoRefArray, aref)
			ap := &cbomAlgoProps{Primitive: info.primitive, ParameterSetIdentifier: info.param}
			if info.level >= 0 {
				lvl := info.level
				ap.NISTQuantumSecurityLevel = &lvl
			}
			var aprops []cbomProperty
			addProp(&aprops, "pqprobe:target", r.Target)
			addProp(&aprops, "pqprobe:checks", strings.Join(a.checks, ","))
			addProp(&aprops, "pqprobe:evidence", a.evidence)
			comps = append(comps, cbomComponent{
				Type: "cryptographic-asset", BOMRef: aref, Name: a.name,
				CryptoProperties: &cbomCryptoProps{AssetType: "algorithm", AlgorithmProperties: ap, OID: info.oid},
				Properties:       aprops,
			})
		}
	}
	doc := cbomDoc{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: cbomUUID(), Version: 1,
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
