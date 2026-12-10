// Package rawtls is a small TLS client that builds ClientHello messages by
// hand, so a probe can send what crypto/tls will not: pure ML-KEM groups, key
// shares for chosen groups only (or none, to force a HelloRetryRequest), ML-DSA
// signature_algorithms, padded and oversized hellos, and pre-TLS-1.2 versions.
//
// It speaks just enough TLS 1.3 to verify the server's Finished message, which
// proves both sides derived the same secret from the key exchange. It never
// sends application data and never authenticates the server.
package rawtls

import "fmt"

// GroupClass says how a named group relates to post-quantum migration.
type GroupClass string

// Group classes.
const (
	ClassClassical GroupClass = "classical"
	ClassHybrid    GroupClass = "hybrid"
	ClassPure      GroupClass = "pure-pq"
	ClassObsolete  GroupClass = "obsolete-draft"
	ClassUnknown   GroupClass = "unknown"
)

// Named groups (IANA "TLS Supported Groups").
const (
	GroupSecp256r1             uint16 = 0x0017
	GroupSecp384r1             uint16 = 0x0018
	GroupSecp521r1             uint16 = 0x0019
	GroupX25519                uint16 = 0x001d
	GroupMLKEM512              uint16 = 0x0200
	GroupMLKEM768              uint16 = 0x0201
	GroupMLKEM1024             uint16 = 0x0202
	GroupSecp256r1MLKEM512     uint16 = 0x11e9
	GroupMLKEM512X25519        uint16 = 0x11ea
	GroupSecp256r1MLKEM768     uint16 = 0x11eb
	GroupX25519MLKEM768        uint16 = 0x11ec
	GroupSecp384r1MLKEM1024    uint16 = 0x11ed
	GroupCurveSM2MLKEM768      uint16 = 0x11ee
	GroupMLKEM1024X448         uint16 = 0x11ef
	GroupX25519Kyber768Draft00 uint16 = 0x6399
)

// GroupInfo describes a named group.
type GroupInfo struct {
	ID    uint16
	Name  string
	Class GroupClass
	// ClientShare and ServerShare are the key_exchange lengths in bytes.
	ClientShare, ServerShare int
	// CanProbe is true when this package can generate a key share for it. For
	// MLKEM512 and the Kyber draft the share is probe-only, see ProbeOnly.
	CanProbe bool
}

var groupTable = []GroupInfo{
	{GroupSecp256r1, "secp256r1", ClassClassical, 65, 65, true},
	{GroupSecp384r1, "secp384r1", ClassClassical, 97, 97, true},
	{GroupSecp521r1, "secp521r1", ClassClassical, 133, 133, true},
	{GroupX25519, "x25519", ClassClassical, 32, 32, true},
	{GroupMLKEM512, "MLKEM512", ClassPure, 800, 768, true},
	{GroupMLKEM768, "MLKEM768", ClassPure, 1184, 1088, true},
	{GroupMLKEM1024, "MLKEM1024", ClassPure, 1568, 1568, true},
	{GroupSecp256r1MLKEM512, "SecP256r1MLKEM512", ClassHybrid, 65 + 800, 65 + 768, false},
	{GroupMLKEM512X25519, "MLKEM512X25519", ClassHybrid, 800 + 32, 768 + 32, false},
	{GroupSecp256r1MLKEM768, "SecP256r1MLKEM768", ClassHybrid, 65 + 1184, 65 + 1088, true},
	{GroupX25519MLKEM768, "X25519MLKEM768", ClassHybrid, 1184 + 32, 1088 + 32, true},
	{GroupSecp384r1MLKEM1024, "SecP384r1MLKEM1024", ClassHybrid, 97 + 1568, 97 + 1568, true},
	{GroupCurveSM2MLKEM768, "curveSM2MLKEM768", ClassHybrid, 65 + 1184, 65 + 1088, false},
	{GroupMLKEM1024X448, "MLKEM1024X448", ClassHybrid, 1568 + 56, 1568 + 56, false},
	{GroupX25519Kyber768Draft00, "X25519Kyber768Draft00", ClassObsolete, 32 + 1184, 32 + 1088, true},
}

// LookupGroup returns the table entry for id; unknown ids come back as ClassUnknown.
func LookupGroup(id uint16) GroupInfo {
	for _, g := range groupTable {
		if g.ID == id {
			return g
		}
	}
	return GroupInfo{ID: id, Name: fmt.Sprintf("0x%04x", id), Class: ClassUnknown}
}

// GroupName returns a readable group name.
func GroupName(id uint16) string { return LookupGroup(id).Name }

// IsPQ reports whether the group has a post-quantum component (hybrid, pure or
// the obsolete Kyber draft).
func IsPQ(id uint16) bool {
	switch LookupGroup(id).Class {
	case ClassHybrid, ClassPure, ClassObsolete:
		return true
	}
	return false
}

// Signature schemes (IANA "TLS SignatureScheme").
const (
	SigRSAPKCS1SHA256   uint16 = 0x0401
	SigRSAPKCS1SHA384   uint16 = 0x0501
	SigRSAPKCS1SHA512   uint16 = 0x0601
	SigECDSAP256SHA256  uint16 = 0x0403
	SigECDSAP384SHA384  uint16 = 0x0503
	SigECDSAP521SHA512  uint16 = 0x0603
	SigRSAPSSRSAESHA256 uint16 = 0x0804
	SigRSAPSSRSAESHA384 uint16 = 0x0805
	SigRSAPSSRSAESHA512 uint16 = 0x0806
	SigEd25519          uint16 = 0x0807
	SigEd448            uint16 = 0x0808
	SigMLDSA44          uint16 = 0x0904
	SigMLDSA65          uint16 = 0x0905
	SigMLDSA87          uint16 = 0x0906
)

// DefaultSigAlgs is what a typical classical client offers.
var DefaultSigAlgs = []uint16{
	SigECDSAP256SHA256, SigECDSAP384SHA384, SigECDSAP521SHA512,
	SigRSAPSSRSAESHA256, SigRSAPSSRSAESHA384, SigRSAPSSRSAESHA512,
	SigEd25519,
	SigRSAPKCS1SHA256, SigRSAPKCS1SHA384, SigRSAPKCS1SHA512,
}

// MLDSASigAlgs are the ML-DSA schemes of draft-ietf-tls-mldsa.
var MLDSASigAlgs = []uint16{SigMLDSA44, SigMLDSA65, SigMLDSA87}

var sigNames = map[uint16]string{
	SigRSAPKCS1SHA256: "rsa_pkcs1_sha256", SigRSAPKCS1SHA384: "rsa_pkcs1_sha384", SigRSAPKCS1SHA512: "rsa_pkcs1_sha512",
	SigECDSAP256SHA256: "ecdsa_secp256r1_sha256", SigECDSAP384SHA384: "ecdsa_secp384r1_sha384", SigECDSAP521SHA512: "ecdsa_secp521r1_sha512",
	SigRSAPSSRSAESHA256: "rsa_pss_rsae_sha256", SigRSAPSSRSAESHA384: "rsa_pss_rsae_sha384", SigRSAPSSRSAESHA512: "rsa_pss_rsae_sha512",
	SigEd25519: "ed25519", SigEd448: "ed448",
	SigMLDSA44: "mldsa44", SigMLDSA65: "mldsa65", SigMLDSA87: "mldsa87",
	0x0911: "slhdsa_sha2_128s", 0x0912: "slhdsa_sha2_128f",
	0x0913: "slhdsa_sha2_192s", 0x0914: "slhdsa_sha2_192f",
	0x0915: "slhdsa_sha2_256s", 0x0916: "slhdsa_sha2_256f",
	0x0917: "slhdsa_shake_128s", 0x0918: "slhdsa_shake_128f",
	0x0919: "slhdsa_shake_192s", 0x091a: "slhdsa_shake_192f",
	0x091b: "slhdsa_shake_256s", 0x091c: "slhdsa_shake_256f",
}

// SigName returns a readable signature scheme name.
func SigName(id uint16) string {
	if n, ok := sigNames[id]; ok {
		return n
	}
	if id >= 0x0911 && id <= 0x091c {
		return fmt.Sprintf("slhdsa (0x%04x)", id)
	}
	return fmt.Sprintf("0x%04x", id)
}

// SigIsPQ reports whether the scheme is ML-DSA or SLH-DSA.
func SigIsPQ(id uint16) bool {
	return (id >= SigMLDSA44 && id <= SigMLDSA87) || (id >= 0x0911 && id <= 0x091c)
}

// TLS 1.3 cipher suites this client can decrypt.
const (
	SuiteAES128GCMSHA256        uint16 = 0x1301
	SuiteAES256GCMSHA384        uint16 = 0x1302
	SuiteChaCha20Poly1305SHA256 uint16 = 0x1303
)

// TLS 1.3 certificate compression algorithms (RFC 8879).
const (
	CertCompZlib   uint16 = 1
	CertCompBrotli uint16 = 2
	CertCompZstd   uint16 = 3
)

// CertCompName returns a readable name for an RFC 8879 compression algorithm.
func CertCompName(id uint16) string {
	switch id {
	case CertCompZlib:
		return "zlib"
	case CertCompBrotli:
		return "brotli"
	case CertCompZstd:
		return "zstd"
	}
	return fmt.Sprintf("0x%04x", id)
}

const versionTLS13 uint16 = 0x0304

var alertNames = map[byte]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
	45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
	49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
	71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	113: "bad_certificate_status_response", 115: "unknown_psk_identity", 116: "certificate_required",
	120: "no_application_protocol",
}

// AlertName returns the RFC name of an alert description.
func AlertName(desc byte) string {
	if n, ok := alertNames[desc]; ok {
		return n
	}
	return "alert"
}
