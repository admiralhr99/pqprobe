// Package dial builds TCP dialers that honour --socks5 and ALL_PROXY/NO_PROXY.
package dial

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// ContextDialer is the subset of net.Dialer that probes need.
type ContextDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// New returns a dialer. A non-empty socks5 ("host:port") wins over the
// environment; otherwise ALL_PROXY/NO_PROXY are honoured (SOCKS5 only, raw TCP).
func New(socks5 string, timeout time.Duration) (ContextDialer, error) {
	base := &net.Dialer{Timeout: timeout}
	if socks5 != "" {
		d, err := proxy.SOCKS5("tcp", socks5, nil, base)
		if err != nil {
			return nil, fmt.Errorf("socks5 %q: %w", socks5, err)
		}
		return wrap(d), nil
	}
	return wrap(proxy.FromEnvironmentUsing(base)), nil
}

// Proxied reports whether New(socks5, ...) sends connections through a proxy:
// socks5 is set, or ALL_PROXY/all_proxy holds a proxy URL x/net/proxy accepts.
// NO_PROXY is not consulted, so it can say yes for a host that is exempt.
// Callers use it to warn about steps that bypass the proxy, such as local DNS.
func Proxied(socks5 string) bool {
	if socks5 != "" {
		return true
	}
	all := os.Getenv("ALL_PROXY")
	if all == "" {
		all = os.Getenv("all_proxy")
	}
	if all == "" {
		return false
	}
	u, err := url.Parse(all)
	if err != nil {
		return false
	}
	_, err = proxy.FromURL(u, proxy.Direct)
	return err == nil
}

func wrap(d proxy.Dialer) ContextDialer {
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd
	}
	return adapter{d}
}

type adapter struct{ d proxy.Dialer }

func (a adapter) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := a.d.Dial(network, addr)
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// SplitHostPort parses "host", "host:port", "[v6]:port" or a bare IPv6 literal.
func SplitHostPort(s string, defPort int) (string, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, fmt.Errorf("empty target")
	}
	if ip := net.ParseIP(s); ip != nil {
		return s, defPort, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") {
			return strings.Trim(s, "[]"), defPort, nil
		}
		return "", 0, fmt.Errorf("target %q: %w", s, err)
	}
	if host == "" {
		return "", 0, fmt.Errorf("target %q: empty host", s)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("target %q: invalid port %q", s, port)
	}
	return host, p, nil
}
