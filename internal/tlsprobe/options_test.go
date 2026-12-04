package tlsprobe

import (
	"context"
	"testing"
	"time"
)

func TestParseProfile(t *testing.T) {
	for in, want := range map[string]Profile{
		"": ProfileStandard, "quick": ProfileQuick, "standard": ProfileStandard, "thorough": ProfileThorough,
		"QUICK": ProfileQuick, " Thorough ": ProfileThorough,
	} {
		got, err := ParseProfile(in)
		if err != nil || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseProfile("deep"); err == nil {
		t.Error("an unknown profile must be rejected")
	}
}

func TestParseRequire(t *testing.T) {
	for in, want := range map[string]string{"": "", "hybrid": RequireHybrid, "pq-only": RequirePQOnly, "PQ-ONLY": RequirePQOnly, " hybrid ": RequireHybrid} {
		got, err := ParseRequire(in)
		if err != nil || got != want {
			t.Errorf("ParseRequire(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"pq", "pure", "none", "hybrid,pq-only"} {
		if _, err := ParseRequire(bad); err == nil {
			t.Errorf("ParseRequire(%q) must fail", bad)
		}
	}
}

func TestOptionsDefaults(t *testing.T) {
	o := Options{Host: "example.com", Port: 443, Retries: -5}.normalized()
	if o.Timeout != 8*time.Second || o.Profile != ProfileStandard || o.PerTarget != defaultPerTarget || o.Retries != 0 || cap(o.sem) != defaultPerTarget {
		t.Errorf("defaults: %+v", o)
	}
	o = Options{Timeout: time.Second, PerTarget: 3, Profile: ProfileQuick, Retries: 2}.normalized()
	if o.Timeout != time.Second || o.PerTarget != 3 || o.Profile != ProfileQuick || o.Retries != 2 || cap(o.sem) != 3 {
		t.Errorf("explicit values were overwritten: %+v", o)
	}
}

func TestOptionsAddrAndSNI(t *testing.T) {
	cases := []struct {
		name string
		o    Options
		addr string
		sni  string
	}{
		{"name", Options{Host: "example.com", Port: 443}, "example.com:443", "example.com"},
		{"trailing dot", Options{Host: "example.com.", Port: 443}, "example.com.:443", "example.com"},
		{"ip literal sends no SNI", Options{Host: "192.0.2.7", Port: 8443}, "192.0.2.7:8443", ""},
		{"ipv6 literal", Options{Host: "2001:db8::1", Port: 443}, "[2001:db8::1]:443", ""},
		{"override", Options{Host: "192.0.2.7", Port: 443, SNI: "pq.example.com"}, "192.0.2.7:443", "pq.example.com"},
		{"override that is an IP is dropped", Options{Host: "example.com", Port: 443, SNI: "192.0.2.9"}, "example.com:443", ""},
		{"all-ips: dial the address, name the host", Options{Host: "example.com", IP: "2001:db8::2", Port: 443}, "[2001:db8::2]:443", "example.com"},
	}
	for _, c := range cases {
		if got := c.o.addr(); got != c.addr {
			t.Errorf("%s: addr %q, want %q", c.name, got, c.addr)
		}
		if got := c.o.sni(); got != c.sni {
			t.Errorf("%s: sni %q, want %q", c.name, got, c.sni)
		}
	}
}

func TestAcquire(t *testing.T) {
	// Without a semaphore (Control, ad-hoc use) acquire never blocks.
	release, err := Options{}.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release()

	o := Options{PerTarget: 1}.normalized()
	first, err := o.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The slot is taken: a second acquire waits until its context ends.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := o.acquire(ctx); err == nil {
		t.Fatal("second acquire should have blocked until the deadline")
	}
	first()
	second, err := o.acquire(context.Background())
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	second()
}
