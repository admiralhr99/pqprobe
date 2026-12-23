package localcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/admiralhr99/pqprobe/internal/check"
)

func TestOpenVPNVersions(t *testing.T) {
	for _, c := range []struct {
		out  string
		want check.Status
		has  string
	}{
		{"OpenVPN 2.7.9 aarch64-apple-darwin27.2.0 [SSL (OpenSSL)] [LZO]\nlibrary versions: OpenSSL 4.1.0 23 Oct 2026, LZO 2.10\n", check.Pass, "key agreement"},
		{"OpenVPN 2.6.19 x86_64-pc-linux-gnu [SSL (OpenSSL)]\nlibrary versions: OpenSSL 3.0.13 30 Jan 2024, LZO 2.10\n", check.Fail, "no ML-KEM"},
		{"OpenVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)]\nlibrary versions: OpenSSL 3.5.4 30 Sep 2025, LZO 2.10\n", check.Pass, "X25519MLKEM768"},
		{"OpenVPN 2.6.12 x86_64 [SSL (mbed TLS)]\nlibrary versions: mbed TLS 3.6.2, LZO 2.10\n", check.Warn, "mbed TLS 3.6"},
		{"OpenVPN 2.6.0 x86_64\n", check.Unknown, "could not be read"},
	} {
		r, ok := openvpnResult([]byte(c.out))
		if !ok || r.Status != c.want || !strings.Contains(r.Detail, c.has) {
			t.Errorf("%q: %+v", c.out, r)
		}
		if c.want == check.Fail && r.Fix == "" {
			t.Errorf("fail without a fix: %+v", r)
		}
	}
	if strings.Contains(func() string {
		r, _ := openvpnResult([]byte("OpenVPN 2.6.14 x\nlibrary versions: OpenSSL 3.5.4\n"))
		return r.Detail
	}(), "key agreement") {
		t.Error("2.6 does not log the key agreement group")
	}
	// openvpn --version exits 1; it is found in sbin when PATH lacks it.
	r := Versions(context.Background(), script{
		"/opt/homebrew/sbin/openvpn --version": entry("OpenVPN 2.7.9 arm64 [SSL (OpenSSL)]\nlibrary versions: OpenSSL 3.6.0 1 Oct 2025\n", 1),
	})
	if res := r.Find("LOCAL-OPENVPN"); res == nil || res.Status != check.Pass {
		t.Fatalf("sbin openvpn: %+v", res)
	}
}
