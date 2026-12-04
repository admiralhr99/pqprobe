package sshprobe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// SSH_MSG_KEXINIT (RFC 4253 section 7.1).
const msgKexInit = 20

// KexInit holds the algorithm name-lists a server advertises before any
// key exchange has happened, so it can be read without authenticating.
type KexInit struct {
	Kex      []string
	HostKeys []string
	EncC2S   []string
	EncS2C   []string
	MacC2S   []string
	MacS2C   []string
	CompC2S  []string
	CompS2C  []string
}

var errShort = errors.New("truncated KEXINIT")

// ParseKexInit decodes a KEXINIT payload (starting at the message type byte).
func ParseKexInit(p []byte) (*KexInit, error) {
	if len(p) < 1+16 || p[0] != msgKexInit {
		return nil, fmt.Errorf("not a KEXINIT payload")
	}
	rest := p[1+16:] // skip type and cookie
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		if len(rest) < 4 {
			return nil, errShort
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return nil, errShort
		}
		s := string(rest[:n])
		rest = rest[n:]
		if s == "" {
			lists = append(lists, nil)
		} else {
			lists = append(lists, strings.Split(s, ","))
		}
	}
	return &KexInit{
		Kex: lists[0], HostKeys: lists[1],
		EncC2S: lists[2], EncS2C: lists[3],
		MacC2S: lists[4], MacS2C: lists[5],
		CompC2S: lists[6], CompS2C: lists[7],
	}, nil
}

// IsPQKex reports whether a KEX algorithm name is a post-quantum hybrid.
func IsPQKex(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"mlkem", "sntrup", "kyber", "ntruprime"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// IsPQHostKey reports whether a host/public key algorithm is post-quantum or PQ-hybrid.
func IsPQHostKey(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"mldsa", "ml-dsa", "dilithium", "slh-dsa", "falcon"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// IsExperimentalPQHostKey flags the pre-OpenSSH-10.6 vendor-suffixed name.
func IsExperimentalPQHostKey(name string) bool {
	return IsPQHostKey(name) && strings.HasSuffix(strings.ToLower(name), "@openssh.com")
}
