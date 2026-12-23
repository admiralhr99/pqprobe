package sshprobe

import (
	"slices"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// legacyAlgs are advertised algorithms that rest on SHA-1, a 64-bit block
// cipher, single DES, RC4 or MD5. NIST IR 8547 (October 2026) disallows
// 112-bit symmetric algorithms (3DES) after 2030 and SHA-1 in validated
// modules after 2030; OpenSSH disabled ssh-rsa (SHA-1 signatures) in 8.8 and
// the SHA-1 key exchanges earlier. The value names the reason.
var legacyAlgs = map[string]string{
	"diffie-hellman-group1-sha1":         "SHA-1, 1024-bit group",
	"diffie-hellman-group14-sha1":        "SHA-1",
	"diffie-hellman-group-exchange-sha1": "SHA-1",
	"gss-group1-sha1-":                   "SHA-1, 1024-bit group",
	"gss-group14-sha1-":                  "SHA-1",
	"gss-gex-sha1-":                      "SHA-1",
	"ssh-rsa":                            "SHA-1 signatures",
	"ssh-dss":                            "DSA, SHA-1 signatures",
	"ssh-rsa-cert-v01@openssh.com":       "SHA-1 signatures",
	"ssh-dss-cert-v01@openssh.com":       "DSA, SHA-1 signatures",
	"3des-cbc":                           "112-bit, 64-bit block",
	"3des-ctr":                           "112-bit, 64-bit block",
	"blowfish-cbc":                       "64-bit block",
	"blowfish-ctr":                       "64-bit block",
	"cast128-cbc":                        "64-bit block",
	"cast128-ctr":                        "64-bit block",
	"idea-cbc":                           "64-bit block",
	"des-cbc":                            "56-bit DES",
	"des-cbc@ssh.com":                    "56-bit DES",
	"arcfour":                            "RC4",
	"arcfour128":                         "RC4",
	"arcfour256":                         "RC4",
	"hmac-sha1":                          "SHA-1",
	"hmac-sha1-96":                       "SHA-1",
	"hmac-sha1-etm@openssh.com":          "SHA-1",
	"hmac-sha1-96-etm@openssh.com":       "SHA-1",
	"hmac-md5":                           "MD5",
	"hmac-md5-96":                        "MD5",
	"hmac-md5-etm@openssh.com":           "MD5",
	"hmac-md5-96-etm@openssh.com":        "MD5",
	"hmac-ripemd160":                     "RIPEMD-160",
	"hmac-ripemd160@openssh.com":         "RIPEMD-160",
	"hmac-ripemd160-etm@openssh.com":     "RIPEMD-160",
	"umac-64@openssh.com":                "64-bit tag",
	"umac-64-etm@openssh.com":            "64-bit tag",
	"ecdh-sha2-1.3.132.0.10":             "secp256k1, not a NIST curve",
	"diffie-hellman-group-exchange-sha1@ssh.com": "SHA-1",
}

// legacyName returns the reason a name is legacy, or "". The GSS-API key
// exchanges carry a mechanism suffix, so they match by prefix.
func legacyName(a string) string {
	if r, ok := legacyAlgs[a]; ok {
		return r
	}
	for p, r := range legacyAlgs {
		if strings.HasSuffix(p, "-") && strings.HasPrefix(a, p) {
			return r
		}
	}
	return ""
}

// legacyResult lists the legacy algorithms the server advertises, by list.
// It is about classical hygiene, never changes the posture, and reads only
// the advertised lists: a client that does not offer these never uses them.
func legacyResult(ki *KexInit) check.Result {
	res := check.Result{ID: "SSH-LEGACY-ALGS", Title: "Legacy algorithms offered (SHA-1, 3DES and other 64-bit ciphers, MD5)"}
	var found []string
	var lists []string
	for _, l := range []struct {
		name, directive string
		algs            []string
	}{
		{"kex", "KexAlgorithms", ki.Kex},
		{"host key", "HostKeyAlgorithms", ki.HostKeys},
		{"cipher", "Ciphers", append(slices.Clone(ki.EncC2S), ki.EncS2C...)},
		{"MAC", "MACs", append(slices.Clone(ki.MacC2S), ki.MacS2C...)},
	} {
		var hits []string
		for _, a := range l.algs {
			if r := legacyName(a); r != "" {
				h := cleanText(a) + " (" + r + ")"
				if !slices.Contains(hits, h) {
					hits = append(hits, h)
				}
			}
		}
		if len(hits) > 0 {
			found = append(found, l.name+": "+strings.Join(hits, ", "))
			lists = append(lists, l.directive)
		}
	}
	if len(found) == 0 {
		res.Status = check.Pass
		res.Detail = "no SHA-1, MD5, DES, 3DES, RC4 or 64-bit-block algorithm is offered"
		return res
	}
	res.Status = check.Warn
	res.Detail = strings.Join(found, "; ") + ". NIST IR 8547 disallows 3DES after 2030 and SHA-1 in validated modules after 2030; " +
		"a client that still offers these can be served them"
	res.Fix = "Remove them from " + strings.Join(lists, ", ") + " in sshd_config (prefix the list with - to subtract, e.g. " +
		"KexAlgorithms -diffie-hellman-group14-sha1), then reload sshd. Check the result with ssh -Q and pqprobe ssh."
	return res
}
