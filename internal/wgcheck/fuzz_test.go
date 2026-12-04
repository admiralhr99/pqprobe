package wgcheck

import (
	"fmt"
	"strings"
	"testing"
)

func FuzzParseConf(f *testing.F) {
	f.Add("[Interface]\nPrivateKey = " + key(1) + "\nPostUp = rosenpass x\n[Peer]\n# a\nPublicKey = " + key(2) + "\nPresharedKey = " + key(3) + "\n")
	f.Add("[Peer]\nPresharedKey = !!!\n")
	f.Add("x")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseConf(strings.NewReader(s))
		if err != nil {
			return
		}
		r := AnalyzeConf("fuzz.conf", c, 0o600, true)
		dump := fmt.Sprintf("%+v", r)
		for _, p := range c.Peers {
			if len(p.PresharedKey) >= 16 && strings.Contains(dump, p.PresharedKey) {
				t.Fatal("PSK in the report")
			}
		}
	})
}

func FuzzParseDump(f *testing.F) {
	f.Add(string(dumpAll(key(1), "", 0)), true)
	f.Add("priv\tpub\t51820\toff\n"+key(10)+"\t"+key(1)+"\t(none)\t10.0.0.0/24\t0\t0\t0\toff\n", false)
	f.Fuzz(func(t *testing.T, s string, all bool) {
		_, _ = ParseDump([]byte(s), all)
	})
}
