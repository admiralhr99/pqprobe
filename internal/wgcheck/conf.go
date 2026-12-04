// Package wgcheck analyses WireGuard post-quantum posture.
//
// WireGuard's own handshake is Curve25519 only. The practical PQ mitigation is
// a 256-bit pre-shared key mixed into the handshake (static, or rotated by
// Rosenpass), so recorded traffic stays unreadable to a future quantum
// attacker as long as the PSK stays secret. This package checks exactly that.
// A static PSK is rated partial (no post-quantum forward secrecy, and only as
// safe as the channel it was copied over); pq needs observed rotation.
package wgcheck

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// Peer is one [Peer] section of a wg-quick configuration.
type Peer struct {
	Label        string
	PublicKey    string
	PresharedKey string
	Endpoint     string
	AllowedIPs   []string
}

// Conf is a parsed wg-quick configuration.
type Conf struct {
	Interface map[string]string
	Peers     []Peer
}

// ParseConf parses wg-quick syntax. A comment line directly under [Peer] is
// used as the peer's label.
func ParseConf(r io.Reader) (*Conf, error) {
	c := &Conf{Interface: map[string]string{}}
	sc := bufio.NewScanner(r)
	section, cur, lineNo := "", -1, 0
	seenKey := false
	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		comment := ""
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			comment = strings.TrimSpace(raw[i+1:])
			raw = strings.TrimSpace(raw[:i])
		}
		if raw == "" {
			if comment != "" && cur >= 0 && !seenKey && c.Peers[cur].Label == "" {
				c.Peers[cur].Label = comment
			}
			continue
		}
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			section = strings.ToLower(strings.TrimSpace(raw[1 : len(raw)-1]))
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				cur, seenKey = len(c.Peers)-1, false
			}
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key, val := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section {
		case "interface":
			// wg-quick runs every PreUp/PostUp/PreDown/PostDown line in order,
			// so a hook key may repeat; keep all of them.
			if isHookKey(key) && c.Interface[key] != "" {
				c.Interface[key] += "\n" + val
			} else {
				c.Interface[key] = val
			}
		case "peer":
			seenKey = true
			p := &c.Peers[cur]
			switch key {
			case "publickey":
				p.PublicKey = val
			case "presharedkey":
				p.PresharedKey = val
			case "endpoint":
				p.Endpoint = val
			case "allowedips":
				for _, a := range strings.Split(val, ",") {
					if a = strings.TrimSpace(a); a != "" {
						p.AllowedIPs = append(p.AllowedIPs, a)
					}
				}
			}
		default:
			return nil, fmt.Errorf("line %d: key outside [Interface]/[Peer]", lineNo)
		}
	}
	return c, sc.Err()
}

func isHookKey(k string) bool {
	return k == "preup" || k == "postup" || k == "predown" || k == "postdown"
}

// startsRosenpass reports whether a PreUp/PostUp hook mentions Rosenpass,
// which then sets the peers' PSKs at runtime instead of this file.
func startsRosenpass(iface map[string]string) bool {
	return strings.Contains(strings.ToLower(iface["preup"]+"\n"+iface["postup"]), "rosenpass")
}

func label(p Peer) string {
	if p.Label != "" {
		return p.Label
	}
	if len(p.PublicKey) >= 8 {
		return p.PublicKey[:8]
	}
	return "peer"
}

// validPSK reports whether s is a base64 32-byte key and whether it is all zero.
func validPSK(s string) (ok, zero bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return false, false
	}
	for _, x := range b {
		if x != 0 {
			return true, false
		}
	}
	return true, true
}

const pskFix = "Generate a 256-bit PSK with `wg genpsk`, set PresharedKey for this peer on both ends, " +
	"and (recommended) run Rosenpass to rotate it with a post-quantum key exchange."

// AnalyzeConf checks a parsed configuration. mode is the file mode when known.
func AnalyzeConf(path string, c *Conf, mode fs.FileMode, haveMode bool) *check.Report {
	rep := check.New("wireguard-conf", path)
	if len(c.Peers) == 0 {
		rep.Add(check.Result{ID: "WG-PSK", Title: "Peers", Status: check.Unknown, Detail: "no [Peer] sections found"})
		return rep
	}

	valid, runtime, missing := 0, 0, 0
	seen := map[[32]byte][]string{}
	hasSecret := c.Interface["privatekey"] != ""
	hook := startsRosenpass(c.Interface)
	var public [][]byte
	for _, p := range c.Peers {
		if b, err := base64.StdEncoding.DecodeString(p.PublicKey); err == nil {
			public = append(public, b)
		}
	}
	private, _ := base64.StdEncoding.DecodeString(c.Interface["privatekey"])
	var patterns []check.Result
	for _, p := range c.Peers {
		l := label(p)
		res := check.Result{ID: "WG-PSK", Subject: l, Title: "Peer " + l + ": pre-shared key"}
		switch {
		case p.PresharedKey == "" && hook:
			runtime++
			res.Status = check.Unknown
			res.Detail = "no PresharedKey in this file, but a PreUp/PostUp hook starts Rosenpass, which sets the PSK at runtime; " +
				"check the running interface with `pqprobe wireguard live --watch 150s`"
		case p.PresharedKey == "":
			missing++
			res.Status, res.Fix = check.Fail, pskFix
			res.Detail = "no PresharedKey: handshake is Curve25519-only, recorded traffic is exposed to a future quantum attacker " +
				"(if Rosenpass, NetBird or another tool sets a PSK at runtime, check with `pqprobe wireguard live --watch 150s`)"
		default:
			hasSecret = true
			ok, zero := validPSK(p.PresharedKey)
			b, _ := base64.StdEncoding.DecodeString(p.PresharedKey)
			weak, pattern := "", ""
			if ok && !zero {
				weak, pattern = pskIssue(b, public, private)
			}
			switch {
			case !ok:
				missing++
				res.Status, res.Detail, res.Fix = check.Fail, "PresharedKey is not a base64 32-byte key", pskFix
			case zero:
				missing++
				res.Status, res.Detail, res.Fix = check.Fail, "all-zero PresharedKey is equivalent to none", pskFix
			case weak != "":
				missing++
				res.Status, res.Detail, res.Fix = check.Fail, weak, pskFix
			default:
				res.Status, res.Detail = check.Pass, "256-bit PSK present (static in this file)"
				valid++
				seen[sha256.Sum256(b)] = append(seen[sha256.Sum256(b)], l)
				if pattern != "" {
					patterns = append(patterns, check.Result{ID: "WG-PSK-PATTERN", Subject: l, Title: "Peer " + l + ": PSK pattern",
						Status: check.Warn, Detail: pattern, Fix: "Replace it with the output of `wg genpsk` on both ends."})
				}
			}
		}
		rep.Add(res)
	}
	for _, r := range patterns {
		rep.Add(r)
	}

	for _, peers := range seen {
		if len(peers) > 1 {
			rep.Add(check.Result{ID: "WG-PSK-REUSE", Title: "PSK reused across peers", Status: check.Warn,
				Detail: "same PSK on " + strings.Join(peers, ", ") + "; one leaked peer exposes the others",
				Fix:    "Use a distinct PSK per peer."})
		}
	}
	if valid > 0 {
		d := "a PSK in a config file does not rotate, so there is no post-quantum forward secrecy: if it ever leaks, every recorded session " +
			"is exposed to a future quantum attacker; add Rosenpass for a PQ-authenticated PSK that rotates about every 2 minutes"
		if hook {
			d = "a PreUp/PostUp hook starts Rosenpass, which replaces this PSK at runtime; this file alone cannot show that it does: " +
				"check with `pqprobe wireguard live --watch 150s`"
		}
		rep.Add(check.Result{ID: "WG-PSK-STATIC", Title: "PSK rotation", Status: check.Info, Detail: d})
	}
	if haveMode && hasSecret {
		if mode.Perm()&0o077 != 0 {
			rep.Add(check.Result{ID: "WG-CONF-PERMS", Title: "Config file permissions", Status: check.Fail,
				Detail: fmt.Sprintf("mode %04o is readable by group/others and the file holds keys", mode.Perm()),
				Fix:    "chmod 600 " + path})
		} else {
			rep.Add(check.Result{ID: "WG-CONF-PERMS", Title: "Config file permissions", Status: check.Pass,
				Detail: fmt.Sprintf("mode %04o", mode.Perm())})
		}
	}

	rep.Posture = confPosture(len(c.Peers), valid, runtime, missing)
	rep.Auth = check.AuthClassical
	rep.Add(curve25519Note())
	rep.SetEvidence(check.EvidenceConfigured)
	rep.Note(staticPSKNote)
	return rep
}

// staticPSKNote explains why a PSK alone is rated partial, never pq.
const staticPSKNote = "A static PSK keeps recorded traffic confidential only while it stays secret, and only if it was never sent over a channel " +
	"a quantum attacker could have recorded; it gives no post-quantum forward secrecy, and WireGuard still authenticates with Curve25519. " +
	"pqprobe therefore rates a static PSK partial; pq needs rotation seen on every peer by `wireguard live --watch`."

// confPosture rates a configuration file. A file can only show a static PSK,
// so the best it can earn is partial; a peer whose PSK Rosenpass sets at
// runtime cannot be judged from the file.
func confPosture(peers, valid, runtime, missing int) check.Posture {
	switch {
	case missing == peers:
		return check.PostureClassical
	case missing > 0:
		return check.PosturePartial
	case runtime > 0:
		return check.PostureUnknown
	case valid > 0:
		return check.PosturePartial
	}
	return check.PostureUnknown
}

// pskIssue inspects a decoded, non-zero 32-byte PSK. weak is set when the PSK
// is not a separate secret at all; pattern is set when its bytes show a pattern
// a random key practically never has (fewer than 8 distinct byte values: about
// 1 in 10^37 for a random key). Neither measures randomness, so a key without
// a pattern can still be weak.
func pskIssue(psk []byte, public [][]byte, private []byte) (weak, pattern string) {
	for _, k := range public {
		if bytes.Equal(k, psk) {
			return "the PresharedKey equals a peer's public key, which is not secret: equivalent to no PSK", ""
		}
	}
	if len(private) > 0 && bytes.Equal(private, psk) {
		return "the PresharedKey equals the interface private key, so it is not a separate secret and the peer holds this host's private key", ""
	}
	distinct := map[byte]struct{}{}
	for _, x := range psk {
		distinct[x] = struct{}{}
	}
	if len(distinct) < 8 {
		return "", fmt.Sprintf("the PSK has only %d distinct byte values; a key from `wg genpsk` practically never does, so it was "+
			"typed or derived by hand (pqprobe sees this pattern only, it cannot measure randomness)", len(distinct))
	}
	return "", ""
}

// curve25519Note is the advisory line shared by the config and live reports.
func curve25519Note() check.Result {
	return check.Result{ID: "WG-CURVE25519", Title: "Curve25519 in the WireGuard handshake (advisory)", Status: check.Info,
		Detail: "WireGuard has no non-Curve25519 option, and the NSA advisory of 2026-12-02 tells operators to inventory 256-bit curves. " +
			"The PSK is mixed into the key derivation, so session keys do not depend on Curve25519 alone; it is the only mitigation inside the protocol",
		Fix: "WireGuard cannot move off Curve25519: keep a PSK on every peer and rotate it with Rosenpass; traffic that must stay within P-384/ML-KEM-1024 policy cannot use WireGuard."}
}
