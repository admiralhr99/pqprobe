package openvpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/admiralhr99/pqprobe/internal/dial"
)

// retransmit is how long an unacknowledged control packet waits over UDP
// before it is sent again (OpenVPN's own reliability layer starts at 2s).
const retransmit = time.Second

// quietAfter is how long a session waits for a TLS reply after its last
// write or the server's last acknowledgement. OpenVPN does not forward the
// TLS alert of a refused handshake: once the TLS library fails, the session
// goes silent (even the acknowledgement of the message that failed is never
// sent) until the server's handshake window expires. The hard reset already
// showed the path works, so this silence is how a refusal looks.
const quietAfter = 5 * time.Second

// ErrSilent is returned by Read when the server sent no TLS bytes within
// quietAfter of the last write or acknowledgement.
var ErrSilent = errors.New("no TLS reply: the OpenVPN server went silent after the handshake message (it drops the TLS alert of a refused handshake, so a refusal looks like this)")

// ErrNoReset means the server never answered the client's hard reset. A
// server with tls-auth or tls-crypt silently drops packets without the right
// key, so this is also what a probe without the client profile gets.
var ErrNoReset = errors.New("no answer to the OpenVPN hard reset (a server with tls-auth or tls-crypt drops packets without its key: probe it with the client profile)")

// Stats counts the control-channel sessions a Dialer opened, so a report can
// say whether the TLS probes reached the server at all.
type Stats struct {
	Opened  atomic.Int64 // the server answered the hard reset
	NoReset atomic.Int64 // it did not, before the deadline
	Failed  atomic.Int64 // the connection itself failed
}

// Dialer opens an OpenVPN control channel to a server and returns a net.Conn
// that carries TLS records in it, so the TLS probes run unchanged. Every Dial
// is a new OpenVPN session; none goes past the TLS handshake.
type Dialer struct {
	Base  dial.ContextDialer // for TCP; UDP needs a direct *net.Dialer
	Proto string             // "udp" (default) or "tcp"
	Wrap  Wrap
	Stats *Stats
}

// resetWait caps how long a session waits for the server's hard reset: a
// server answers within a round trip, and the reset is resent every second.
const resetWait = 6 * time.Second

// DialContext ignores network: the transport is d.Proto. Once a server has
// left a session's reset unanswered and answered none, later sessions fail
// at once instead of waiting again.
func (d *Dialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	if d.Stats != nil && d.Stats.NoReset.Load() > 0 && d.Stats.Opened.Load() == 0 {
		d.Stats.NoReset.Add(1)
		return nil, ErrNoReset
	}
	c, err := d.dial(ctx, addr)
	if d.Stats != nil {
		switch {
		case err == nil:
			d.Stats.Opened.Add(1)
		case errors.Is(err, ErrNoReset):
			d.Stats.NoReset.Add(1)
		default:
			d.Stats.Failed.Add(1)
		}
	}
	return c, err
}

func (d *Dialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	var base net.Conn
	var err error
	tcp := d.Proto == "tcp"
	switch {
	case tcp:
		bd := d.Base
		if bd == nil {
			bd = &net.Dialer{}
		}
		base, err = bd.DialContext(ctx, "tcp", addr)
	default:
		nd, ok := d.Base.(*net.Dialer)
		if d.Base != nil && !ok {
			return nil, errors.New("OpenVPN over UDP cannot go through a SOCKS5 proxy; use openvpn+tcp:// for a server that listens on TCP")
		}
		if nd == nil {
			nd = &net.Dialer{}
		}
		base, err = nd.DialContext(ctx, "udp", addr)
	}
	if err != nil {
		return nil, err
	}
	c := &Conn{base: base, tcp: tcp, wrap: d.Wrap, nextID: 1, expect: 1,
		ooo: map[uint32][]byte{}, unacked: map[uint32]*packet{}, ntime: uint32(time.Now().Unix())}
	if tcp {
		c.stream = bufio.NewReader(base)
	}
	if _, err := rand.Read(c.local[:]); err != nil {
		base.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = base.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	c.rdl = time.Now().Add(resetWait)
	if dl, ok := ctx.Deadline(); ok && dl.Before(c.rdl) {
		c.rdl = dl
	}
	if err := c.open(ctx); err != nil {
		base.Close()
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		if errors.Is(err, context.DeadlineExceeded) || timeout(err) {
			return nil, ErrNoReset
		}
		return nil, err
	}
	c.rdl = time.Time{}
	_ = base.SetDeadline(time.Time{})
	return c, nil
}

// Conn is one OpenVPN control-channel session carrying TLS records. It runs
// OpenVPN's reliability layer just far enough for a TLS handshake: it numbers
// and acknowledges control messages, reorders what arrives, and resends its
// own unacknowledged packets over UDP while it waits for data.
type Conn struct {
	base   net.Conn
	stream *bufio.Reader // TCP: packets are framed with a 16-bit length
	tcp    bool
	wrap   Wrap
	local  [sessionIDLen]byte
	remote [sessionIDLen]byte

	sendCounter uint32 // replay counter of tls-auth / tls-crypt
	ntime       uint32
	nextID      uint32
	expect      uint32
	ooo         map[uint32][]byte
	unacked     map[uint32]*packet
	acks        []uint32 // message IDs to acknowledge
	rbuf        []byte
	rdl, wdl    time.Time
	resetSeen   bool
	// quietSince is the last write or acknowledgement while no TLS bytes
	// have come back since the last write; zero once a reply arrives.
	quietSince time.Time
}

func (c *Conn) replay() [replayLen]byte {
	c.sendCounter++
	var r [replayLen]byte
	binary.BigEndian.PutUint32(r[:4], c.sendCounter)
	binary.BigEndian.PutUint32(r[4:], c.ntime)
	return r
}

// send writes one packet with its protection.
func (c *Conn) send(p *packet) error {
	b := c.wrap.seal(p, c.replay())
	if c.tcp {
		if len(b) > 0xffff {
			return errors.New("control packet too large")
		}
		b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}
	_ = c.base.SetWriteDeadline(c.wdl)
	_, err := c.base.Write(b)
	return err
}

// recv reads one packet, waiting until deadline.
func (c *Conn) recv(deadline time.Time) ([]byte, error) {
	_ = c.base.SetReadDeadline(deadline)
	if c.tcp {
		var lb [2]byte
		if _, err := io.ReadFull(c.stream, lb[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c.stream, b); err != nil {
			return nil, err
		}
		return b, nil
	}
	b := make([]byte, 65536)
	n, err := c.base.Read(b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

func timeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// open sends the hard reset and waits for the server's.
func (c *Conn) open(ctx context.Context) error {
	op := byte(opHardResetClientV2)
	if c.wrap.Mode == "tls-crypt-v2" {
		op = opHardResetClientV3
	}
	reset := &packet{op: op, session: c.local, id: 0}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(c.rdl) {
			return ErrNoReset
		}
		if err := c.send(reset); err != nil {
			return err
		}
		wait := time.Now().Add(retransmit)
		if c.tcp || (!c.rdl.IsZero() && c.rdl.Before(wait)) {
			wait = c.rdl
		}
		for {
			b, err := c.recv(wait)
			if err != nil {
				if timeout(err) && !c.tcp && (c.rdl.IsZero() || time.Now().Before(c.rdl)) {
					break // resend the reset
				}
				if timeout(err) || errors.Is(err, io.EOF) {
					return ErrNoReset
				}
				return err
			}
			p, err := c.wrap.open(b)
			if err != nil || p.op != opHardResetServerV2 || !c.acksOurs(p, 0) {
				continue
			}
			c.remote = p.session
			c.resetSeen = true
			c.acks = append(c.acks, p.id)
			c.expect = p.id + 1
			return nil
		}
	}
}

// acksOurs reports whether p acknowledges message id of this session.
func (c *Conn) acksOurs(p *packet, id uint32) bool {
	if len(p.acks) == 0 || p.remote != c.local {
		return false
	}
	for _, a := range p.acks {
		if a == id {
			return true
		}
	}
	return false
}

// takeAcks returns up to maxAcks pending acknowledgements.
func (c *Conn) takeAcks() []uint32 {
	n := min(len(c.acks), maxAcks)
	out := append([]uint32(nil), c.acks[:n]...)
	c.acks = c.acks[n:]
	return out
}

// Write sends b as control messages, each with the pending acknowledgements.
func (c *Conn) Write(b []byte) (int, error) {
	if !c.wdl.IsZero() && time.Now().After(c.wdl) {
		return 0, os.ErrDeadlineExceeded
	}
	c.quietSince = time.Now()
	for off := 0; off < len(b); off += maxControlPayloadSize {
		end := min(off+maxControlPayloadSize, len(b))
		p := &packet{op: opControlV1, session: c.local, acks: c.takeAcks(), remote: c.remote, id: c.nextID,
			payload: append([]byte(nil), b[off:end]...)}
		c.nextID++
		c.unacked[p.id] = p
		if err := c.send(p); err != nil {
			return off, err
		}
	}
	return len(b), nil
}

// Read returns TLS bytes in order, acknowledging every control message.
func (c *Conn) Read(b []byte) (int, error) {
	for len(c.rbuf) == 0 {
		wait := c.rdl
		if !c.tcp && len(c.unacked) > 0 {
			if next := time.Now().Add(retransmit); wait.IsZero() || next.Before(wait) {
				wait = next
			}
		}
		if !c.quietSince.IsZero() {
			quiet := c.quietSince.Add(quietAfter)
			if !time.Now().Before(quiet) {
				return 0, ErrSilent
			}
			if wait.IsZero() || quiet.Before(wait) {
				wait = quiet
			}
		}
		raw, err := c.recv(wait)
		if err != nil {
			if timeout(err) && (c.rdl.IsZero() || time.Now().Before(c.rdl)) {
				if len(c.unacked) > 0 && !c.tcp {
					c.resend()
				}
				continue
			}
			if timeout(err) {
				return 0, os.ErrDeadlineExceeded
			}
			return 0, err
		}
		if err := c.handle(raw); err != nil {
			return 0, err
		}
	}
	n := copy(b, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// handle processes one packet from the server.
func (c *Conn) handle(raw []byte) error {
	p, err := c.wrap.open(raw)
	if err != nil || p.session != c.remote {
		return nil // noise, another session, or a forgery: ignore it
	}
	if len(p.acks) > 0 && p.remote == c.local {
		for _, a := range p.acks {
			delete(c.unacked, a)
		}
		if !c.quietSince.IsZero() {
			c.quietSince = time.Now()
		}
	}
	switch p.op {
	case opControlV1:
		c.acks = append(c.acks, p.id)
		switch {
		case p.id == c.expect:
			if len(p.payload) > 0 {
				c.quietSince = time.Time{}
			}
			c.rbuf = append(c.rbuf, p.payload...)
			c.expect++
			for {
				next, ok := c.ooo[c.expect]
				if !ok {
					break
				}
				delete(c.ooo, c.expect)
				c.rbuf = append(c.rbuf, next...)
				c.expect++
			}
		case p.id > c.expect && len(c.ooo) < 64:
			c.ooo[p.id] = p.payload
		}
	case opHardResetServerV2:
		c.acks = append(c.acks, p.id) // our acknowledgement was lost
	default:
		return nil
	}
	return c.flushAcks()
}

// flushAcks sends the pending acknowledgements in P_ACK_V1 packets.
func (c *Conn) flushAcks() error {
	for len(c.acks) > 0 {
		if err := c.send(&packet{op: opAckV1, session: c.local, acks: c.takeAcks(), remote: c.remote}); err != nil {
			return err
		}
	}
	return nil
}

// resend sends every unacknowledged control message again, in order, with a
// fresh replay counter (OpenVPN's replay protection drops repeats).
func (c *Conn) resend() {
	for id := c.expectSent(); id < c.nextID; id++ {
		if p, ok := c.unacked[id]; ok {
			p.acks, p.remote = c.takeAcks(), c.remote
			_ = c.send(p)
		}
	}
}

// expectSent is the lowest message ID still unacknowledged.
func (c *Conn) expectSent() uint32 {
	low := c.nextID
	for id := range c.unacked {
		low = min(low, id)
	}
	return low
}

// Close ends the session. The server forgets it when its handshake window
// expires; nothing is sent.
func (c *Conn) Close() error { return c.base.Close() }

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return c.base.LocalAddr() }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return c.base.RemoteAddr() }

// SetDeadline implements net.Conn.
func (c *Conn) SetDeadline(t time.Time) error {
	c.rdl, c.wdl = t, t
	return nil
}

// SetReadDeadline implements net.Conn.
func (c *Conn) SetReadDeadline(t time.Time) error { c.rdl = t; return nil }

// SetWriteDeadline implements net.Conn.
func (c *Conn) SetWriteDeadline(t time.Time) error { c.wdl = t; return nil }

// String names the transport for logs.
func (c *Conn) String() string {
	proto := "udp"
	if c.tcp {
		proto = "tcp"
	}
	mode := c.wrap.Mode
	if mode == "" {
		mode = "no tls-auth/tls-crypt"
	}
	return fmt.Sprintf("openvpn/%s (%s)", proto, mode)
}
