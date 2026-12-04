package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestTransient(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.DeadlineExceeded, true},
		{os.ErrDeadlineExceeded, true},
		{io.EOF, true},
		{io.ErrUnexpectedEOF, true},
		{syscall.ECONNRESET, true},
		{syscall.EPIPE, true},
		{fmt.Errorf("read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer"), true},
		{fmt.Errorf("tls: first record does not look like a TLS handshake EOF"), true},
		{&net.DNSError{IsTimeout: true}, true},
		{fmt.Errorf("remote error: tls: handshake failure"), false},
		{fmt.Errorf("dial tcp 127.0.0.1:1: connect: connection refused"), false},
		{fmt.Errorf("tls: first record does not look like a TLS handshake"), false},
		{errSkipped, false},
	}
	for _, c := range cases {
		if got := transient(c.err); got != c.want {
			t.Errorf("transient(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestRetrying(t *testing.T) {
	timeout := os.ErrDeadlineExceeded
	cases := []struct {
		name    string
		retries int
		errs    []error // returned by successive attempts
		calls   int32
	}{
		{"succeeds first time", 2, []error{nil}, 1},
		{"recovers after two timeouts", 2, []error{timeout, timeout, nil}, 3},
		{"gives up after the retry budget", 1, []error{timeout, timeout, timeout}, 2},
		{"no retries by default", 0, []error{timeout, nil}, 1},
		{"an alert is an answer", 3, []error{fmt.Errorf("remote error: tls: handshake failure"), nil}, 1},
		{"a refused connection is an answer", 3, []error{fmt.Errorf("connect: connection refused"), nil}, 1},
	}
	for _, c := range cases {
		var calls atomic.Int32
		retrying(context.Background(), Options{Retries: c.retries}, func() error {
			i := int(calls.Add(1)) - 1
			if i >= len(c.errs) {
				return nil
			}
			return c.errs[i]
		})
		if calls.Load() != c.calls {
			t.Errorf("%s: %d attempts, want %d", c.name, calls.Load(), c.calls)
		}
	}
}

func TestRetryingStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	start := time.Now()
	retrying(ctx, Options{Retries: 5}, func() error {
		if calls.Add(1) == 1 {
			cancel()
		}
		return os.ErrDeadlineExceeded
	})
	if calls.Load() != 1 || time.Since(start) > time.Second {
		t.Errorf("a cancelled context must stop the retries: %d calls in %s", calls.Load(), time.Since(start))
	}
}

func TestWithConnReleasesTheSlotAndClosesTheConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	closed := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c) // returns when the client closes
		close(closed)
	}()
	o := Options{
		Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Timeout: time.Second,
		Dialer: &net.Dialer{}, PerTarget: 1,
	}.normalized()
	if err := withConn(context.Background(), o, func(net.Conn) error { return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the connection was not closed")
	}
	if len(o.sem) != 0 {
		t.Fatal("the semaphore slot was not released")
	}
	// A dial error must release the slot as well.
	bad := o
	bad.Port = 1
	_ = withConn(context.Background(), bad, func(net.Conn) error { return nil })
	if len(o.sem) != 0 {
		t.Fatal("a failed dial leaked a slot")
	}
}

func TestWithConnCancelClosesABlockedRead(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		time.Sleep(3 * time.Second) // never answers
		c.Close()
	}()
	o := Options{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Timeout: 10 * time.Second, Dialer: &net.Dialer{}}.normalized()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	err = withConn(ctx, o, func(c net.Conn) error {
		_, err := c.Read(make([]byte, 1))
		return err
	})
	if err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("cancelling the context must unblock the read: err=%v after %s", err, time.Since(start))
	}
}

func TestSkippedOutcomesAreReportedAsNotRun(t *testing.T) {
	r := newRunner(context.Background(), Options{})
	if oc, ran := r.goOut("nope"); ran || !errors.Is(oc.err, errSkipped) {
		t.Errorf("goOut: %+v %v", oc, ran)
	}
	if ro, ran := r.rawOut("nope"); ran || !errors.Is(ro.err, errSkipped) {
		t.Errorf("rawOut: %+v %v", ro, ran)
	}
	if lo, ran := r.oldOut("nope"); ran || !errors.Is(lo.err, errSkipped) {
		t.Errorf("oldOut: %+v %v", lo, ran)
	}
}
