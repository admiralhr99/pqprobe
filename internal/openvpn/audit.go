package openvpn

import (
	"encoding/pem"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/certinfo"
	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/safetext"
)

// pqGroups are the OpenSSL names of the post-quantum TLS groups, lower case.
var pqGroups = map[string]bool{
	"x25519mlkem768": true, "secp256r1mlkem768": true, "secp384r1mlkem1024": true,
	"mlkem512": true, "mlkem768": true, "mlkem1024": true,
}

// groupToken is one entry of an OpenSSL group list.
type groupToken struct {
	name    string // lower case, without the ?, * and - prefixes
	removed bool   // "-name" takes it out of DEFAULT
}

// parseGroups reads OpenSSL group-list syntax: names separated by ":", tuples
// by "/", "?" for "ignore if unknown", "*" for "send a key share", "-" for
// "remove from DEFAULT".
func parseGroups(s string) []groupToken {
	var out []groupToken
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '/' }) {
		t := groupToken{}
		f = strings.TrimSpace(f)
		for len(f) > 0 && strings.ContainsRune("?*-", rune(f[0])) {
			t.removed = t.removed || f[0] == '-'
			f = f[1:]
		}
		if f != "" {
			t.name = strings.ToLower(f)
			out = append(out, t)
		}
	}
	return out
}

// groupsResult rates the tls-groups option. Without it the TLS library's
// default applies, which is X25519MLKEM768 first from OpenSSL 3.5 on.
func groupsResult(p *Profile) (check.Result, string) {
	res := check.Result{ID: "OVPN-TLS-GROUPS", Title: "TLS key-exchange groups (tls-groups)"}
	d := p.Last("tls-groups")
	if d == nil || len(d.Args) == 0 {
		res.Status = check.Info
		res.Detail = "tls-groups is not set: the TLS library's default applies, which puts X25519MLKEM768 first from OpenSSL 3.5 on and is classical before it (see LOCAL-OPENVPN, or probe the server with --live)"
		return res, "default"
	}
	list := strings.Join(d.Args, " ")
	toks := parseGroups(list)
	var pq, removed []string
	firstPositive, hasDefault := "", false
	for _, t := range toks {
		switch {
		case t.removed && pqGroups[t.name]:
			removed = append(removed, t.name)
		case t.removed:
		case t.name == "default":
			hasDefault = true
			if firstPositive == "" {
				firstPositive = t.name
			}
		default:
			if pqGroups[t.name] {
				pq = append(pq, t.name)
			}
			if firstPositive == "" {
				firstPositive = t.name
			}
		}
	}
	shown := safetext.Clean(list, 160)
	switch {
	case len(pq) > 0 && pqGroups[firstPositive]:
		res.Status = check.Pass
		res.Detail = "tls-groups " + shown + ": a post-quantum group comes first"
		return res, "pq"
	case len(pq) > 0:
		res.Status = check.Warn
		res.Detail = "tls-groups " + shown + ": the post-quantum group comes after " + firstPositive +
			", so a server prefers the classical group and a client sends a classical key share first"
		res.Fix = "Put X25519MLKEM768 first: tls-groups X25519MLKEM768:X25519 (FIPS mode: SecP256r1MLKEM768:secp256r1)."
		return res, "pq-late"
	case hasDefault && len(removed) == 0:
		res.Status = check.Info
		res.Detail = "tls-groups " + shown + " keeps the library's DEFAULT list, which is post-quantum first from OpenSSL 3.5 on. " +
			"OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 lose the preference tuples of a DEFAULT list that is edited (CVE-2026-2673)"
		return res, "default"
	}
	res.Status = check.Fail
	res.Detail = "tls-groups " + shown + " names no post-quantum group, which turns the hybrid key exchange off even with OpenSSL 3.5 or later"
	if len(removed) > 0 {
		res.Detail += " (it removes " + strings.Join(removed, ", ") + ")"
	}
	res.Fix = "Use tls-groups X25519MLKEM768:X25519, or remove the option to get the library default (X25519MLKEM768 first on OpenSSL 3.5+)."
	return res, "classical"
}

// versionResult rates tls-version-min and tls-version-max: hybrid key
// exchange needs TLS 1.3.
func versionResult(p *Profile) (check.Result, bool) {
	res := check.Result{ID: "OVPN-TLS-VERSION", Title: "TLS versions (tls-version-min / tls-version-max)"}
	capped := false
	if d := p.Last("tls-version-max"); d != nil && len(d.Args) > 0 && d.Args[0] != "1.3" {
		res.Status = check.Fail
		res.Detail = "tls-version-max " + safetext.Clean(d.Args[0], 10) + ": TLS 1.3 is off, and with it every post-quantum group"
		res.Fix = "Remove tls-version-max (or set it to 1.3)."
		return res, true
	}
	minV := "1.2 (OpenVPN 2.6 default)"
	if d := p.Last("tls-version-min"); d != nil && len(d.Args) > 0 {
		minV = safetext.Clean(strings.Join(d.Args, " "), 30)
		switch d.Args[0] {
		case "1.3":
			res.Status = check.Pass
			res.Detail = "tls-version-min " + minV + ": only TLS 1.3, so a client that offers a hybrid group can be served it"
			return res, capped
		case "1.0", "1.1":
			res.Status = check.Warn
			res.Detail = "tls-version-min " + minV + ": TLS 1.0 and 1.1 are deprecated (RFC 8996) and have no post-quantum key exchange"
			res.Fix = "Set tls-version-min 1.2 or 1.3."
			return res, capped
		}
	}
	res.Status = check.Info
	res.Detail = "TLS 1.3 is allowed (minimum " + minV + "); a TLS 1.2 client gets classical key exchange"
	return res, capped
}

// wrapResult describes tls-auth, tls-crypt and tls-crypt-v2. None of them is
// a post-quantum key exchange; tls-crypt and tls-crypt-v2 encrypt the whole
// control channel with a pre-shared key, so a recording attacker needs that
// key before the classical key exchange is even visible.
func wrapResult(p *Profile) (check.Result, string) {
	res := check.Result{ID: "OVPN-TLS-WRAP", Title: "Control-channel protection (tls-auth / tls-crypt / tls-crypt-v2)", Status: check.Info}
	switch {
	case p.Has("tls-crypt-v2"):
		res.Detail = "tls-crypt-v2: the control channel, TLS handshake included, is encrypted with a per-client pre-shared key (AES-256-CTR, HMAC-SHA256). " +
			"A recording attacker needs that client's key before the classical key exchange is visible; it is not post-quantum key exchange and protects only while the key stays secret"
		return res, "tls-crypt-v2"
	case p.Has("tls-crypt"):
		res.Detail = "tls-crypt: the control channel, TLS handshake included, is encrypted with a pre-shared key (AES-256-CTR, HMAC-SHA256) that every client holds, " +
			"so one leaked client profile exposes the wrapping for all. It is not post-quantum key exchange and protects only while the key stays secret"
		res.Fix = "Prefer tls-crypt-v2 (a key per client) so one leaked profile does not expose every session's handshake."
		return res, "tls-crypt"
	case p.Has("tls-auth"):
		res.Detail = "tls-auth: control packets are authenticated (HMAC) but not encrypted, so the TLS handshake and its key shares stay readable on the wire"
		res.Fix = "Move to tls-crypt-v2: it also encrypts the handshake with a per-client key."
		return res, "tls-auth"
	}
	res.Detail = "no tls-auth or tls-crypt: the TLS handshake is readable on the wire and the port answers anyone's hard reset"
	res.Fix = "Add tls-crypt-v2 (openvpn --genkey tls-crypt-v2-server, then a client key per client)."
	return res, ""
}

// legacyCiphers are data-channel ciphers with a 64-bit block, 112 bits or
// less, or no encryption, by upper-case OpenSSL name prefix.
var legacyCiphers = []string{"BF-", "DES-", "DESX-", "CAST5-", "RC2-", "IDEA-", "SEED-"}

// cipherResult rates the data-channel ciphers and the HMAC digest.
func cipherResult(p *Profile) check.Result {
	res := check.Result{ID: "OVPN-DATA-CIPHERS", Title: "Data-channel ciphers and HMAC (data-ciphers, cipher, auth)"}
	var names []string
	for _, opt := range []string{"data-ciphers", "ncp-ciphers", "data-ciphers-fallback", "cipher"} {
		if d := p.Last(opt); d != nil && len(d.Args) > 0 {
			for _, c := range strings.Split(d.Args[0], ":") {
				c = strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(c), "?"))
				if c != "" && !slices.Contains(names, c) {
					names = append(names, c)
				}
			}
		}
	}
	var bad, weak []string
	for _, c := range names {
		if c == "NONE" {
			bad = append(bad, "cipher none (no encryption)")
			continue
		}
		for _, l := range legacyCiphers {
			if strings.HasPrefix(c, l) {
				weak = append(weak, safetext.Clean(c, 30))
				break
			}
		}
	}
	if d := p.Last("auth"); d != nil && len(d.Args) > 0 {
		a := strings.ToUpper(strings.ReplaceAll(d.Args[0], "-", ""))
		switch a {
		case "NONE":
			bad = append(bad, "auth none (no HMAC)")
		case "MD5", "SHA1", "RIPEMD160":
			weak = append(weak, "auth "+safetext.Clean(d.Args[0], 20)+" (used by tls-auth and by non-AEAD data channels)")
		}
	}
	switch {
	case len(bad) > 0:
		res.Status = check.Fail
		res.Detail = strings.Join(bad, "; ")
		if len(weak) > 0 {
			res.Detail += "; legacy: " + strings.Join(weak, ", ")
		}
		res.Fix = "Remove cipher none / auth none; use data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305."
	case len(weak) > 0:
		res.Status = check.Warn
		res.Detail = "legacy: " + strings.Join(weak, ", ") + ". 64-bit block ciphers fall to Sweet32 on long sessions; NIST IR 8547 disallows 3DES (112-bit) after 2030 and SHA-1 in validated modules after 2030"
		res.Fix = "Use data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305 (no data-ciphers-fallback) and auth SHA256 or stronger."
	case len(names) == 0:
		res.Status = check.Pass
		res.Detail = "not set: OpenVPN 2.6 negotiates AES-256-GCM, AES-128-GCM or ChaCha20-Poly1305, which a quantum attacker does not weaken in practice"
	default:
		res.Status = check.Pass
		res.Detail = safetext.Clean(strings.Join(names, ", "), 160)
	}
	return res
}

// certResult lists the keys of the certificates the file carries or names.
// They authenticate the server and the clients (signatures are not exposed
// to harvest-now-decrypt-later); a private PKI is outside the browser root
// programs, but its keys still need moving before 2030 under NIST IR 8547.
func certResult(p *Profile) (check.Result, string) {
	res := check.Result{ID: "OVPN-CERT", Title: "Certificate keys (ca, cert, extra-certs)"}
	var parts, weak []string
	auth := check.AuthUnknown
	for _, role := range []string{"cert", "ca", "extra-certs"} {
		s, ok, err := p.File(role)
		if !ok {
			continue
		}
		if err != nil {
			parts = append(parts, role+": unreadable ("+safetext.Clean(err.Error(), 80)+")")
			continue
		}
		rest := []byte(s)
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c := certinfo.Parse(b.Bytes)
			parts = append(parts, fmt.Sprintf("%s %s %s", role, safetext.Clean(c.Subject, 60), c.KeyAlg))
			if c.Tier == certinfo.TierWeak {
				weak = append(weak, safetext.Clean(c.Subject, 60)+": "+c.WeakReason)
			}
			if role == "cert" {
				auth = check.AuthClassical
				if c.Tier == certinfo.TierPostQuantum {
					auth = check.AuthPQ
				}
			}
		}
	}
	switch {
	case len(parts) == 0:
		res.Status = check.Info
		res.Detail = "no certificate in the file or the files it names (a pkcs12 bundle or a management interface may supply them)"
	case len(weak) > 0:
		res.Status = check.Warn
		res.Detail = strings.Join(parts, "; ") + ". Weak: " + strings.Join(weak, "; ")
		res.Fix = "Re-issue with ECDSA P-384 or RSA 3072+ keys and SHA-256 or stronger signatures."
	default:
		res.Status = check.Info
		res.Detail = strings.Join(parts, "; ") + ". Classical keys sign today's handshakes; NIST IR 8547 deprecates them after 2030"
	}
	return res, auth
}

// secretKeyBlocks are inline blocks that hold private or pre-shared keys.
var secretKeyBlocks = []string{"key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12"}

// AnalyzeConf audits one configuration file. mode is the file's mode when
// haveMode is set, for the permission check of inline keys.
func AnalyzeConf(path string, p *Profile, mode fs.FileMode, haveMode bool) *check.Report {
	rep := check.New("openvpn-conf", path)
	if p.Has("secret") && !p.Has("tls-client") && !p.Has("tls-server") && !p.Has("client") {
		rep.Add(check.Result{ID: "OVPN-SECRET", Title: "Static-key mode (secret)", Status: check.Warn,
			Detail: "static-key mode: the data channel uses the pre-shared key directly, with no TLS and no forward secrecy. " +
				"A recording attacker needs that key rather than a quantum computer, but one leak exposes every session ever recorded; OpenVPN 2.6 deprecates the mode",
			Fix: "Move to TLS mode with an OpenVPN linked against OpenSSL 3.5+ (X25519MLKEM768) and tls-crypt-v2."})
		rep.Posture, rep.Auth = check.PosturePartial, check.AuthClassical
		addPerms(rep, path, p, mode, haveMode)
		rep.SetEvidence(check.EvidenceConfigured)
		return rep
	}
	gr, groups := groupsResult(p)
	vr, capped := versionResult(p)
	wr, wrap := wrapResult(p)
	cr, auth := certResult(p)
	rep.Add(gr)
	rep.Add(vr)
	rep.Add(wr)
	rep.Add(cipherResult(p))
	rep.Add(cr)
	addPerms(rep, path, p, mode, haveMode)
	switch {
	case capped || groups == "classical":
		rep.Posture = check.PostureClassical
		if wrap == "tls-crypt" || wrap == "tls-crypt-v2" {
			rep.Posture = check.PosturePartial
			rep.Note("Rated partial, not classical: " + wrap + " hides the classical key exchange behind a pre-shared key, " +
				"which keeps recorded traffic confidential only while that key stays secret and never travelled over a recordable channel.")
		}
	case groups == "pq":
		rep.Posture = check.PosturePQ
		rep.Note("The file asks for a post-quantum group; whether it is used depends on the TLS library on both ends (OpenSSL 3.5+): see LOCAL-OPENVPN or probe with --live.")
	case groups == "pq-late":
		rep.Posture = check.PosturePartial
	default:
		rep.Posture = check.PostureUnknown
		rep.Note("The file leaves the key-exchange group to the TLS library: post-quantum with OpenSSL 3.5+ on both ends, classical before. " +
			"pqprobe local shows this machine's OpenVPN build; pqprobe openvpn --live probes the server.")
	}
	rep.Auth = auth
	rep.SetEvidence(check.EvidenceConfigured)
	return rep
}

func addPerms(rep *check.Report, path string, p *Profile, mode fs.FileMode, haveMode bool) {
	hasSecret := false
	for _, b := range secretKeyBlocks {
		if _, ok := p.Inline[b]; ok {
			hasSecret = true
		}
	}
	if !haveMode || !hasSecret {
		return
	}
	if mode.Perm()&0o077 != 0 {
		rep.Add(check.Result{ID: "OVPN-CONF-PERMS", Title: "Config file permissions", Status: check.Fail,
			Detail: fmt.Sprintf("mode %04o is readable by group/others and the file holds inline keys", mode.Perm()),
			Fix:    "chmod 600 " + path})
		return
	}
	rep.Add(check.Result{ID: "OVPN-CONF-PERMS", Title: "Config file permissions", Status: check.Pass,
		Detail: fmt.Sprintf("mode %04o", mode.Perm())})
}
