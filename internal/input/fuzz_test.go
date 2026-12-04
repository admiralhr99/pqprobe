package input

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"example.com", "example.com:443:tls", "[2001:db8::1]:22:ssh", "smtp://mail.example.com",
		"postgres://db:5432", "host:99999", "[::1", "a:b:c:d", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tg, err := ParseTarget(s)
		if err == nil && (tg.Port < 1 || tg.Port > 65535) {
			t.Fatalf("%q gave port %d", s, tg.Port)
		}
	})
}

func FuzzParseList(f *testing.F) {
	f.Add("example.com\n# c\nmail.example.com:25 mx.example.com\nh:22,sni\n")
	f.Add(strings.Repeat("x", 300))
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseList(strings.NewReader(s), "fuzz")
	})
}

func FuzzParseNmap(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports>` +
		`<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`))
	f.Add([]byte(`<nmaprun><host><hostnames><hostname name="a"/></hostnames></host></nmaprun>`))
	f.Add(bytes.Repeat([]byte("<a>"), 200))
	f.Fuzz(func(t *testing.T, b []byte) {
		res, err := ParseNmap(bytes.NewReader(b))
		if err == nil && res != nil {
			for _, tg := range res.Targets {
				if tg.Port < 1 || tg.Port > 65535 {
					t.Fatalf("port %d", tg.Port)
				}
			}
		}
	})
}
