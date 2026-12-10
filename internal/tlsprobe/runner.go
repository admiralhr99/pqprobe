package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/admiralhr99/pqprobe/internal/neterr"
	"github.com/admiralhr99/pqprobe/internal/rawtls"
)

// errSkipped marks a probe that was not run (profile, early exit).
var errSkipped = errors.New("not probed")

// transient reports whether err looks like a passing failure worth a retry:
// a timeout, a reset or a connection closed without a reply. Alerts, refused
// connections and non-TLS replies are answers, not noise, and are never retried.
func transient(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		neterr.IsReset(err), errors.Is(err, syscall.EPIPE),
		errors.Is(err, rawtls.ErrClosed):
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe") || strings.HasSuffix(msg, "EOF")
}

// retrying runs fn, and again after a short pause while it fails transiently,
// up to o.Retries extra attempts.
func retrying(ctx context.Context, o Options, fn func() error) {
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil || attempt >= o.Retries || ctx.Err() != nil || !transient(err) {
			return
		}
		t := time.NewTimer(time.Duration(attempt+1) * 250 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// withConn takes a semaphore slot, dials with a fresh per-attempt timeout and
// runs fn on the connection. Cancelling the parent context closes the
// connection so a blocked read returns.
func withConn(parent context.Context, o Options, fn func(net.Conn) error) error {
	release, err := o.acquire(parent)
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	conn, err := o.Dialer.DialContext(ctx, "tcp", o.addr())
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(parent, func() { _ = conn.Close() })
	defer stop()
	return fn(conn)
}

type rawOutcome struct {
	out *rawtls.Outcome
	err error
}

type legacyOutcome struct {
	out *rawtls.LegacyOutcome
	err error
}

func rawRun(ctx context.Context, o Options, h rawtls.Hello, ro rawtls.Options) rawOutcome {
	var res rawOutcome
	retrying(ctx, o, func() error {
		res = rawOutcome{}
		res.err = withConn(ctx, o, func(c net.Conn) error {
			var err error
			res.out, err = rawtls.Handshake(c, h, ro)
			return err
		})
		return res.err
	})
	return res
}

func legacyRun(ctx context.Context, o Options, version uint16) legacyOutcome {
	var res legacyOutcome
	retrying(ctx, o, func() error {
		res = legacyOutcome{}
		res.err = withConn(ctx, o, func(c net.Conn) error {
			var err error
			res.out, err = rawtls.ProbeVersion(c, version, o.sni())
			return err
		})
		return res.err
	})
	return res
}

// runner starts probes concurrently and keeps their outcomes by name.
type runner struct {
	ctx  context.Context
	o    Options
	wg   sync.WaitGroup
	mu   sync.Mutex
	gos  map[string]outcome
	raw  map[string]rawOutcome
	old  map[string]legacyOutcome
	quic *quicOutcome
}

func newRunner(ctx context.Context, o Options) *runner {
	return &runner{ctx: ctx, o: o, gos: map[string]outcome{}, raw: map[string]rawOutcome{}, old: map[string]legacyOutcome{}}
}

func (r *runner) spawn(fn func()) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		fn()
	}()
}

func (r *runner) wait() { r.wg.Wait() }

// goHS runs a crypto/tls handshake.
func (r *runner) goHS(name string, curves []tls.CurveID, minV, maxV uint16, suites []uint16) {
	r.spawn(func() {
		oc := handshakeSuites(r.ctx, r.o, curves, minV, maxV, suites)
		r.mu.Lock()
		r.gos[name] = oc
		r.mu.Unlock()
	})
}

// rawHS runs a hand-built handshake.
func (r *runner) rawHS(name string, h rawtls.Hello, ro rawtls.Options) {
	if h.ServerName == "" {
		h.ServerName = r.o.sni()
	}
	r.spawn(func() {
		res := rawRun(r.ctx, r.o, h, ro)
		r.mu.Lock()
		r.raw[name] = res
		r.mu.Unlock()
	})
}

// legacyHS asks whether the server accepts a pre-TLS-1.2 version.
func (r *runner) legacyHS(name string, version uint16) {
	r.spawn(func() {
		res := legacyRun(r.ctx, r.o, version)
		r.mu.Lock()
		r.old[name] = res
		r.mu.Unlock()
	})
}

type quicOutcome struct {
	hybrid  *rawtls.QUICOutcome
	hyErr   error
	hyTries int // attempts with the hybrid hello
	classic *rawtls.QUICOutcome
	clErr   error
}

// quicDecisive reports an answer that says something about the server: a
// ServerHello, a HelloRetryRequest, Version Negotiation or a TLS alert.
// Silence, and a transport-level CONNECTION_CLOSE (a NAT that changed the
// client's port between two datagrams draws one), are tried again.
func quicDecisive(q *rawtls.QUICOutcome) bool {
	return q != nil && (q.Group != 0 || q.HRR || q.VersionNeg || q.HasAlert)
}

// quicRun sends the multi-datagram hybrid hello, up to 1+Retries times while
// the answers are not decisive, and then, only when none was, one
// single-datagram X25519 hello. A server that answers the small hello but
// never the large one is the controlled comparison; one lost datagram on a
// lossy path cannot produce it on its own.
func quicRun(ctx context.Context, o Options) quicOutcome {
	release, err := o.acquire(ctx)
	if err != nil {
		return quicOutcome{hyErr: err}
	}
	defer release()
	timeout := min(o.Timeout, 3*time.Second)
	try := func(groups []uint16) (*rawtls.QUICOutcome, error) {
		actx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return rawtls.ProbeQUIC(actx, o.addr(), o.sni(), groups, groups)
	}
	var res quicOutcome
	hybrid := []uint16{rawtls.GroupX25519MLKEM768, rawtls.GroupX25519}
	for res.hyTries <= o.Retries && ctx.Err() == nil {
		res.hyTries++
		res.hybrid, res.hyErr = try(hybrid)
		if quicDecisive(res.hybrid) {
			return res
		}
	}
	if ctx.Err() == nil {
		res.classic, res.clErr = try([]uint16{rawtls.GroupX25519})
	}
	return res
}

// quicHS probes QUIC v1 (HTTP/3) over UDP for post-quantum hybrid key exchange.
func (r *runner) quicHS() {
	r.spawn(func() {
		res := quicRun(r.ctx, r.o)
		r.mu.Lock()
		r.quic = &res
		r.mu.Unlock()
	})
}

func (r *runner) quicOut() (quicOutcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.quic != nil {
		return *r.quic, true
	}
	return quicOutcome{}, false
}

// goOut returns the outcome of a probe, or a skipped one when it was not run.
func (r *runner) goOut(name string) (outcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if oc, ok := r.gos[name]; ok {
		return oc, true
	}
	return outcome{err: errSkipped}, false
}

func (r *runner) rawOut(name string) (rawOutcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ro, ok := r.raw[name]; ok {
		return ro, true
	}
	return rawOutcome{err: errSkipped}, false
}

func (r *runner) oldOut(name string) (legacyOutcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if lo, ok := r.old[name]; ok {
		return lo, true
	}
	return legacyOutcome{err: errSkipped}, false
}

// certRequested reports whether any handshake, crypto/tls or raw, met a
// CertificateRequest from the server.
func (r *runner) certRequested() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, oc := range r.gos {
		if oc.certReq {
			return true
		}
	}
	for _, ro := range r.raw {
		if ro.out != nil && ro.out.ClientCertRequested {
			return true
		}
	}
	return false
}
