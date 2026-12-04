package sshprobe

import (
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// clientProfile is the key exchange preference list of one client generation.
type clientProfile struct {
	name string
	kex  []string
}

// clientProfiles are the stock KexAlgorithms defaults of OpenSSH generations,
// most recent first. 10.0+ is the list printed by the current OpenBSD
// ssh_config manual; release notes say mlkem768x25519-sha256 arrived in 9.9
// and became the first preference in 10.0, and that sntrup761x25519-sha512@
// openssh.com became the default in 9.0. The older lists keep only entries
// that can decide an outcome. A client with its own KexAlgorithms differs.
var clientProfiles = []clientProfile{
	{name: "OpenSSH 10.0+ default", kex: []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}},
	{name: "OpenSSH 9.0-9.8 default", kex: []string{
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}},
	{name: "OpenSSH 8.x and older", kex: []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}},
}

func isPseudoKex(k string) bool {
	return strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-")
}

// negotiate returns what a client with preference list client negotiates with
// a server that supports server: the first entry of the client's list that the
// server also lists (RFC 4253 section 7.1). The server's order plays no part.
// The empty string means the two have nothing in common.
func negotiate(client, server []string) string {
	have := make(map[string]bool, len(server))
	for _, s := range server {
		have[s] = true
	}
	for _, c := range client {
		if have[c] {
			return c
		}
	}
	return ""
}

func describeKex(k string) string {
	switch {
	case k == "":
		return "no common KEX, the connection fails"
	case IsPQKex(k):
		return k + " (PQ)"
	}
	return k + " (classical)"
}

// addClientOutcomes records which KEX each stock client generation would
// negotiate with the server and sets posture, mode and fallback from it. The
// status follows the newest stock client, since that is what most connections
// use: the older generations are listed for context only.
func addClientOutcomes(rep *check.Report, ki *KexInit) {
	var parts []string
	newest := ""
	for i, p := range clientProfiles {
		got := negotiate(p.kex, ki.Kex)
		if i == 0 {
			newest = got
		}
		parts = append(parts, p.name+" -> "+describeKex(got))
	}
	anyPQ, classical := false, false
	for _, k := range ki.Kex {
		switch {
		case isPseudoKex(k):
		case IsPQKex(k):
			anyPQ = true
		default:
			classical = true
		}
	}
	newestPQ := newest != "" && IsPQKex(newest)

	res := check.Result{ID: "SSH-CLIENT-OUTCOMES", Title: "KEX negotiated by stock OpenSSH clients",
		Detail: strings.Join(parts, "; "), Evidence: check.EvidenceDerived}
	switch {
	case !anyPQ:
		res.Status = check.Info
	case newestPQ:
		res.Status = check.Pass
	default:
		res.Status = check.Warn
		res.Fix = "Also offer mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com: stock OpenSSH clients do not offer the hybrids this server has."
		rep.Posture = check.PosturePartial
	}
	rep.Add(res)

	switch {
	case !anyPQ:
		rep.Mode = check.ModeClassicalOnly
	case !classical:
		rep.Mode = check.ModeHybridRequired
	case newestPQ:
		rep.Mode = check.ModeHybridPreferred
	default:
		rep.Mode = check.ModeClassicalPreferred
	}
	if classical {
		rep.Fallback = check.FallbackAccepted
	} else {
		rep.Fallback = check.FallbackRefused
	}
}
