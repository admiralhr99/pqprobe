package dial

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestSplitHostPort(t *testing.T) {
	good := map[string][2]any{
		"example.com":      {"example.com", 443},
		"example.com:8443": {"example.com", 8443},
		"[::1]:22":         {"::1", 22},
		"::1":              {"::1", 443},
		"[::1]":            {"::1", 443},
		"192.0.2.1":        {"192.0.2.1", 443},
		"192.0.2.1:2087":   {"192.0.2.1", 2087},
	}
	for in, want := range good {
		h, p, err := SplitHostPort(in, 443)
		if err != nil || h != want[0].(string) || p != want[1].(int) {
			t.Errorf("%q: got %q %d err %v, want %v", in, h, p, err, want)
		}
	}
	for _, in := range []string{"", "  ", ":443", "host:0", "host:99999", "host:x"} {
		if _, _, err := SplitHostPort(in, 443); err == nil {
			t.Errorf("%q should fail", in)
		}
	}
}

func TestProxied(t *testing.T) {
	cases := []struct {
		name, flag, all, allLower string
		want                      bool
	}{
		{"nothing set", "", "", "", false},
		{"flag", "127.0.0.1:1080", "", "", true},
		{"ALL_PROXY socks5", "", "socks5://127.0.0.1:1080", "", true},
		{"all_proxy socks5h", "", "", "socks5h://127.0.0.1:1080", true},
		{"flag wins over an unusable env value", "127.0.0.1:1080", "gopher://x", "", true},
		{"unsupported scheme is ignored by the dialer", "", "gopher://127.0.0.1:1", "", false},
		{"unparsable value is ignored by the dialer", "", "://", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS == "windows" { // one variable: Windows ignores the case of names
				v := c.all
				if v == "" {
					v = c.allLower
				}
				t.Setenv("ALL_PROXY", v)
			} else {
				t.Setenv("ALL_PROXY", c.all)
				t.Setenv("all_proxy", c.allLower)
			}
			if got := Proxied(c.flag); got != c.want {
				t.Errorf("Proxied(%q) with ALL_PROXY=%q all_proxy=%q = %v, want %v", c.flag, c.all, c.allLower, got, c.want)
			}
		})
	}
}

// socks5 is a minimal no-auth SOCKS5 server that records the requested address
// and then closes, enough to prove the dialer really goes through the proxy.
func socks5(t *testing.T) (addr string, requested chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	requested = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 262)
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, buf[:int(buf[1])]) // methods
		_, _ = c.Write([]byte{5, 0})
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		var host string
		switch buf[3] {
		case 3: // domain
			_, _ = io.ReadFull(c, buf[:1])
			n := int(buf[0])
			_, _ = io.ReadFull(c, buf[:n])
			host = string(buf[:n])
		case 1:
			_, _ = io.ReadFull(c, buf[:4])
			host = net.IP(buf[:4]).String()
		}
		_, _ = io.ReadFull(c, buf[:2])
		port := int(buf[0])<<8 | int(buf[1])
		requested <- net.JoinHostPort(host, itoa(port))
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
	}()
	return l.Addr().String(), requested
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestDialerUsesSOCKS5(t *testing.T) {
	proxy, requested := socks5(t)
	d, err := New(proxy, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DialContext(context.Background(), "tcp", "target.example:443")
	if err == nil {
		t.Fatal("proxy refused the connection, dial should fail")
	}
	select {
	case got := <-requested:
		if got != "target.example:443" {
			t.Fatalf("proxy was asked for %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial never reached the SOCKS5 proxy")
	}
}

func TestDialerContextCancel(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// a proxy that accepts and then stays silent
	go func() {
		c, err := l.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			c.Close()
		}
	}()
	d, _ := New(l.Addr().String(), 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := d.DialContext(ctx, "tcp", "x.example:443"); err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancellation took %s", time.Since(start))
	}
}
