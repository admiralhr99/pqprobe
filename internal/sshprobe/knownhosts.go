package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/admiralhr99/pqprobe/internal/check"
)

// KnownHosts is a parsed OpenSSH known_hosts file. A confirming exchange
// proves that the server holds the private key of the host key it sent; only
// a comparison with a key the user already trusts says whether it is the
// server they meant. This is that comparison.
type KnownHosts struct {
	Path  string
	lines []khLine
	multi bool // the lines come from more than one file, so results name the file
}

type khLine struct {
	n       int      // line number, 1-based
	path    string   // source file path
	marker  string   // "", "@revoked" or "@cert-authority"
	pats    []string // host patterns, hashed or plain
	keyType string
	blob    []byte
}

// maxKnownHostsBytes bounds what is read from a known_hosts file.
const maxKnownHostsBytes = 16 << 20

// LoadKnownHosts reads and parses a known_hosts file.
func LoadKnownHosts(p string) (*KnownHosts, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseKnownHosts(io.LimitReader(f, maxKnownHostsBytes), p)
}

// MergeKnownHosts joins parsed known_hosts files in order, the way ssh reads its
// user and global files together. Nil entries are skipped; the result is nil
// when none is left.
func MergeKnownHosts(ks ...*KnownHosts) *KnownHosts {
	var m *KnownHosts
	var paths []string
	for _, k := range ks {
		if k == nil {
			continue
		}
		if m == nil {
			m = &KnownHosts{}
		}
		m.lines = append(m.lines, k.lines...)
		paths = append(paths, k.Path)
	}
	if m == nil {
		return nil
	}
	m.Path = strings.Join(paths, ", ")
	m.multi = len(paths) > 1
	return m
}

// ParseKnownHosts parses known_hosts lines: [marker] patterns keytype key
// [comment]. Lines it cannot parse are skipped, as ssh does.
func ParseKnownHosts(r io.Reader, p string) (*KnownHosts, error) {
	k := &KnownHosts{Path: p}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		l := khLine{n: n, path: p}
		if strings.HasPrefix(f[0], "@") {
			l.marker, f = f[0], f[1:]
		}
		if len(f) < 3 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			continue
		}
		l.pats, l.keyType, l.blob = strings.Split(f[0], ","), f[1], blob
		k.lines = append(k.lines, l)
	}
	return k, sc.Err()
}

// knownHostNames are the names ssh looks a host up by: the host itself on
// port 22, "[host]:port" on any other port, and the address when it is known.
func knownHostNames(host string, port int, ip string) []string {
	form := func(h string) string {
		h = strings.ToLower(h)
		if port == 22 {
			return h
		}
		return "[" + h + "]:" + strconv.Itoa(port)
	}
	names := []string{form(host)}
	if ip != "" && net.ParseIP(host) == nil && !strings.EqualFold(ip, host) {
		names = append(names, form(ip))
	}
	return names
}

// hostMatches applies one line's patterns to name the way ssh does: a hashed
// entry (|1|salt|hash) matches by HMAC-SHA1, a plain one by glob with * and ?,
// and a matching negated pattern (!pat) rules the line out.
func hostMatches(pats []string, name string) bool {
	matched := false
	for _, p := range pats {
		neg := strings.HasPrefix(p, "!")
		if neg {
			p = p[1:]
		}
		var ok bool
		if strings.HasPrefix(p, "|1|") {
			ok = hashedMatch(p, name)
		} else {
			ok = globMatch(strings.ToLower(p), name)
		}
		if ok && neg {
			return false
		}
		matched = matched || ok
	}
	return matched
}

// globMatch is ssh's pattern match: * is any run of characters, ? is one
// character, and everything else (brackets of "[host]:port" included) is
// literal.
func globMatch(p, s string) bool {
	star, back := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(p) && (p[i] == '?' || p[i] == s[j]):
			i++
			j++
		case i < len(p) && p[i] == '*':
			star, back = i, j
			i++
		case star >= 0:
			back++
			i, j = star+1, back
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}

func hashedMatch(p, name string) bool {
	parts := strings.Split(p, "|") // "", "1", salt, hash
	if len(parts) != 4 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[2])
	want, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	m := hmac.New(sha1.New, salt)
	m.Write([]byte(name))
	return hmac.Equal(m.Sum(nil), want)
}

// lookup returns the lines whose patterns match one of the names.
func (k *KnownHosts) lookup(names []string) []khLine {
	var out []khLine
	for _, l := range k.lines {
		for _, n := range names {
			if hostMatches(l.pats, n) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}

// keyTypes lists the plain (unmarked) key types known_hosts holds for names.
func (k *KnownHosts) keyTypes(names []string) map[string]bool {
	types := map[string]bool{}
	for _, l := range k.lookup(names) {
		if l.marker == "" {
			types[l.keyType] = true
		}
	}
	return types
}

// hostKeyType is the key type a host-key signature algorithm uses.
func hostKeyType(alg string) string {
	if strings.HasPrefix(alg, "rsa-sha2-") {
		return "ssh-rsa"
	}
	return alg
}

// preferKnown moves the algorithms whose key type known_hosts already holds
// for this host to the front, as ssh does, so the server signs with a key
// that can be compared. The order is otherwise unchanged.
func preferKnown(offer []string, known map[string]bool) []string {
	if len(known) == 0 {
		return offer
	}
	out := append([]string(nil), offer...)
	sort.SliceStable(out, func(i, j int) bool {
		return known[hostKeyType(out[i])] && !known[hostKeyType(out[j])]
	})
	return out
}

// Fingerprint is the OpenSSH SHA256 fingerprint of a public key blob.
func Fingerprint(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// knownHostsResult compares the host key a confirming exchange received with
// known_hosts. evidence is the strength of the exchange the key came from.
func knownHostsResult(k *KnownHosts, names []string, keyType string, blob []byte, evidence string) check.Result {
	fp := Fingerprint(blob)
	keyType = cleanText(keyType)
	res := check.Result{ID: "SSH-HOSTKEY-KNOWN", Title: "Host key against known_hosts (" + cleanText(k.Path) + ")", Evidence: evidence}
	loc := func(l khLine) string {
		if k.multi && l.path != "" {
			return fmt.Sprintf("%s:%d", cleanText(l.path), l.n)
		}
		return fmt.Sprintf("line %d", l.n)
	}
	lines := k.lookup(names)
	var match *khLine
	var same, other []khLine
	var ca bool
	for i := range lines {
		l := lines[i]
		switch l.marker {
		case "@revoked":
			if bytes.Equal(l.blob, blob) {
				res.Status = check.Fail
				res.Detail = fmt.Sprintf("the %s host key %s is marked @revoked on %s", keyType, fp, loc(l))
				res.Fix = "Do not connect: the key was revoked. Find out why before removing the line."
				return res
			}
		case "@cert-authority":
			ca = true
		case "":
			if bytes.Equal(l.blob, blob) {
				if match == nil {
					match = &lines[i]
				}
				continue
			}
			if l.keyType == keyType {
				same = append(same, l)
			} else {
				other = append(other, l)
			}
		}
	}
	if match != nil {
		res.Status = check.Pass
		res.Detail = fmt.Sprintf("the %s host key %s matches %s: this is the server known_hosts trusts", keyType, fp, loc(*match))
		return res
	}
	switch {
	case len(same) > 0:
		res.Status = check.Warn
		res.Detail = fmt.Sprintf("known_hosts holds a different %s key for this host (%s); the server sent %s. Either the host key "+
			"was replaced, or this path does not lead to the server known_hosts trusts (a man in the middle)", keyType, loc(same[0]), fp)
		res.Fix = "Compare the server's fingerprint out of band (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub on the server) before you run ssh-keygen -R <host>."
	case len(other) > 0:
		var types []string
		for _, l := range other {
			types = append(types, cleanText(l.keyType))
		}
		res.Status = check.Info
		res.Detail = fmt.Sprintf("known_hosts holds this host only with other key types (%s); the server signed with %s (%s), "+
			"which cannot be compared", strings.Join(types, ", "), keyType, fp)
	case ca:
		res.Status = check.Info
		res.Detail = "known_hosts trusts a certificate authority for this host; pqprobe does not request host certificates, so the CA is not checked (server key " + fp + ")"
	default:
		res.Status = check.Info
		res.Detail = fmt.Sprintf("host not in known_hosts, so its identity is not checked; the server's %s key is %s", keyType, fp)
	}
	return res
}
