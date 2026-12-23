// Package check defines the result model shared by every pqprobe probe.
//
// Status semantics are fail-safe: unknown, warn and info never count as a pass,
// so a blocked or intercepted probe can never look clean.
package check

import "strings"

// Status is the outcome of a single check.
type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Warn    Status = "warn"
	Unknown Status = "unknown"
	Info    Status = "info"
)

// Posture is the overall post-quantum standing of one target.
type Posture string

const (
	// PosturePQ: a post-quantum (or PQ-resistant) mechanism is in effect.
	PosturePQ Posture = "pq"
	// PosturePartial: PQ is available but not (always) used, or only some
	// peers have it, or the protection is a static WireGuard PSK (no
	// post-quantum forward secrecy, and only as safe as the PSK's distribution).
	PosturePartial Posture = "partial"
	// PostureClassical: only classical key exchange is in effect.
	PostureClassical Posture = "classical"
	// PostureUnknown: the probe could not decide.
	PostureUnknown Posture = "unknown"
)

// Result is one check outcome. IDs are stable and safe to match in CI.
type Result struct {
	ID      string `json:"id"`
	Subject string `json:"subject,omitempty"`
	Title   string `json:"title"`
	Status  Status `json:"status"`
	Detail  string `json:"detail,omitempty"`
	Fix     string `json:"fix,omitempty"`
	Raw     string `json:"raw,omitempty"` // raw alert/error so users can verify the classification
	// Evidence says how strong the observation behind the result is.
	Evidence string `json:"evidence,omitempty"`
	// Policy names the policy that changed this result's status, if any.
	Policy string `json:"policy,omitempty"`
}

// Evidence strengths, strongest first. A result with status unknown has none.
const (
	EvidenceHandshake  = "completed_handshake" // a full handshake was completed
	EvidenceAlert      = "server_alert"        // the server explicitly refused
	EvidenceAdvertised = "advertised"          // algorithm list sent by the server, nothing negotiated
	EvidenceConfigured = "configured"          // read from a configuration file
	EvidenceObserved   = "observed_state"      // read from live local state or tools
	EvidenceDerived    = "derived"             // concluded from other results, not observed directly

	// Raw-handshake evidence. The ladder, strongest first: completed_handshake
	// (server Finished verified), server_key_share (the ServerHello carried a
	// well-formed share for the group, Finished not verified), hello_retry_request
	// (the server asked for the group in a HelloRetryRequest), advertised.
	EvidenceKeyShare    = "server_key_share"
	EvidenceHRR         = "hello_retry_request"
	EvidenceServerHello = "server_hello"          // the ServerHello named the version asked for (pre-TLS-1.3 probes)
	EvidenceComparison  = "controlled_comparison" // concluded by comparing probes that differ in one property
	// EvidenceReply is a plaintext protocol reply: the capability list or the
	// refusal a STARTTLS server sent, or its acceptance of the upgrade.
	EvidenceReply = "server_reply"
	// EvidenceSASelected is an IKEv2 responder's IKE_SA_INIT response that
	// selected the transform; the key exchange itself was not completed.
	EvidenceSASelected = "sa_selected"
)

// Mode values of Report.Mode: how a TLS server treats clients with and
// without post-quantum support.
const (
	ModeHybridPreferred    = "hybrid-preferred"    // hybrid accepted, a default client gets it, classical-only clients are still served
	ModeHybridRequired     = "hybrid-required"     // hybrid accepted, classical-only clients are refused
	ModePurePQRequired     = "pure-pq-required"    // only pure ML-KEM groups accepted as PQ, classical clients refused
	ModeClassicalPreferred = "classical-preferred" // PQ accepted, but a default client is served classical
	ModeClassicalOnly      = "classical-only"      // no PQ group accepted
	ModeUnknown            = "unknown"
)

// Auth values of Report.Auth: how the target proves who it is. The posture
// covers key exchange only (harvest-now-decrypt-later); a server with a
// post-quantum key exchange still authenticates with classical signatures
// until its certificate or host key changes.
const (
	AuthPQ          = "pq"           // what a default client gets is post-quantum
	AuthPQAvailable = "pq-available" // a post-quantum option exists; a default client still gets classical
	AuthClassical   = "classical"
	AuthUnknown     = "unknown"
)

// Fallback values of Report.Fallback: does a client without PQ still connect?
const (
	FallbackAccepted = "classical-accepted"
	FallbackRefused  = "classical-refused"
	FallbackUnknown  = "unknown"
)

// Score is the optional 100-point rating (--score). The rubric follows the one
// published for rauchg/ismywebsitepostquantum; Parts shows where every point
// came from so the number can be checked.
type Score struct {
	Total int         `json:"total"`
	Max   int         `json:"max"`
	Grade string      `json:"grade"`
	Parts []ScorePart `json:"parts"`
	Notes []string    `json:"notes,omitempty"`
}

// ScorePart is one line of the rubric.
type ScorePart struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Detail string `json:"detail,omitempty"`
}

// SetEvidence labels every result that has no evidence yet and is not unknown.
func (r *Report) SetEvidence(ev string) {
	for i := range r.Results {
		if r.Results[i].Evidence == "" && r.Results[i].Status != Unknown {
			r.Results[i].Evidence = ev
		}
	}
}

// Report groups the results of one probe against one target.
type Report struct {
	Service string `json:"service"`
	Target  string `json:"target"`
	IP      string `json:"ip,omitempty"` // the address probed when --all-ips scans each address of a name
	// StartTLS is the protocol (smtp, imap, pop3, ftp, postgres) whose in-band
	// upgrade carried the TLS probes; empty when TLS starts at the first byte.
	StartTLS string  `json:"starttls,omitempty"`
	Posture  Posture `json:"posture"`
	// Auth is the authentication standing (see the Auth* constants); empty
	// for reports that have none, such as the local-machine checks.
	Auth string `json:"auth,omitempty"`
	// Mode and Fallback describe how a TLS server treats clients with and
	// without PQ support (see the Mode* and Fallback* constants).
	Mode     string `json:"mode,omitempty"`
	Fallback string `json:"fallback,omitempty"`
	// TLS holds structured facts of a TLS report: the cipher suite and the
	// served leaf certificate. Nil for other services.
	TLS     *TLSFacts `json:"tls,omitempty"`
	Score   *Score    `json:"score,omitempty"`
	Results []Result  `json:"results"`
	Notes   []string  `json:"notes,omitempty"`
	// Origin is the file the report came from, for output formats that
	// point at files (SARIF); nil for a target given on the command line.
	Origin *Origin `json:"-"`
}

// Origin names a file and, when known, the line a report came from.
type Origin struct {
	File string // as the user gave it
	Line int    // 1-based; 0 when the whole file is meant
}

// TLSFacts are facts from completed TLS handshakes.
type TLSFacts struct {
	// CipherSuite is the IANA name of the cipher suite of the classical
	// control handshake, or of the TLS 1.2 handshake on a server without TLS
	// 1.3; CipherSuiteID is its code point ("0x1301").
	CipherSuite   string `json:"cipher_suite,omitempty"`
	CipherSuiteID string `json:"cipher_suite_id,omitempty"`
	Leaf          *Leaf  `json:"leaf,omitempty"`
}

// Leaf describes the leaf certificate a server presented. Key and signature
// names follow TLS-CERT-CHAIN (RSA-2048, ECDSA-P-256, ML-DSA-65, SHA256-RSA).
type Leaf struct {
	Subject    string `json:"subject"`
	Issuer     string `json:"issuer"`
	Serial     string `json:"serial"`             // hex bytes, colon separated
	NotBefore  string `json:"not_before"`         // RFC 3339, UTC
	NotAfter   string `json:"not_after"`          // RFC 3339, UTC
	SHA256     string `json:"sha256"`             // of the DER certificate
	KeyAlg     string `json:"key_alg"`            // the subject public key
	KeyBits    int    `json:"key_bits,omitempty"` // RSA modulus or EC field size
	SigAlg     string `json:"sig_alg"`            // the issuer's signature on it
	SPKISHA256 string `json:"spki_sha256"`        // of the SubjectPublicKeyInfo
}

// New returns an empty report with an unknown posture.
func New(service, target string) *Report {
	return &Report{Service: service, Target: target, Posture: PostureUnknown}
}

// Add appends a result.
func (r *Report) Add(res Result) { r.Results = append(r.Results, res) }

// Note appends a free-text note shown under the report.
func (r *Report) Note(s string) { r.Notes = append(r.Notes, s) }

// Find returns the first result with the given ID, or nil.
func (r *Report) Find(id string) *Result {
	for i := range r.Results {
		if r.Results[i].ID == id {
			return &r.Results[i]
		}
	}
	return nil
}

// ValidFailOn reports whether threshold is a valid --fail-on value.
func ValidFailOn(threshold string) bool {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "", "none", "classical", "partial", "unknown":
		return true
	}
	return false
}

// FailsOn reports whether posture p violates the --fail-on threshold.
// Thresholds: classical, partial, unknown, none.
func FailsOn(p Posture, threshold string) bool {
	switch strings.ToLower(strings.TrimSpace(threshold)) {
	case "classical":
		return p == PostureClassical
	case "partial":
		return p == PostureClassical || p == PosturePartial
	case "unknown":
		return p != PosturePQ
	default:
		return false
	}
}
