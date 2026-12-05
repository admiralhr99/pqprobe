package sshprobe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/admiralhr99/pqprobe/internal/neterr"
)

// maxSessionBytes bounds everything read from one connection: banner lines
// plus a few packets. A hostile server cannot make a scan buffer more.
const maxSessionBytes = 1 << 20

// session is one TCP connection after the server's identification string.
type session struct {
	conn   net.Conn
	r      *bufio.Reader
	banner string
	cancel context.CancelFunc
}

// openSession dials the target and reads the server's identification string.
// Lines before it are skipped, as RFC 4253 section 4.2 allows.
func openSession(ctx context.Context, o Options) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	conn, err := o.Dialer.DialContext(ctx, "tcp", o.addr())
	if err != nil {
		cancel()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	go func() { // unblock reads when the context is cancelled
		<-ctx.Done()
		_ = conn.SetDeadline(time.Now())
	}()
	s := &session{conn: conn, r: bufio.NewReader(io.LimitReader(conn, maxSessionBytes)), cancel: cancel}
	for i := 0; i < 32; i++ { // servers may print text lines before the banner
		line, err := s.r.ReadString('\n')
		if err != nil {
			s.close()
			return nil, fmt.Errorf("reading banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			s.banner = strings.TrimRight(line, "\r\n")
			break
		}
	}
	if s.banner == "" {
		s.close()
		return nil, fmt.Errorf("no SSH banner (not an SSH server?)")
	}
	return s, nil
}

func (s *session) close() {
	s.cancel()
	_ = s.conn.Close()
}

// sendBanner writes pqprobe's identification string.
func (s *session) sendBanner() error {
	_, err := io.WriteString(s.conn, clientBanner+"\r\n")
	return err
}

// readKexInit returns the server's KEXINIT payload and its parse, skipping a
// few SSH_MSG_IGNORE/DEBUG messages in front of it.
func (s *session) readKexInit() ([]byte, *KexInit, error) {
	for i := 0; i < 4; i++ {
		payload, err := readPacket(s.r)
		if err != nil {
			return nil, nil, err
		}
		if len(payload) > 0 && payload[0] == msgKexInit {
			ki, err := ParseKexInit(payload)
			if err != nil {
				return nil, nil, err
			}
			return payload, ki, nil
		}
	}
	return nil, nil, fmt.Errorf("no KEXINIT received")
}

// transient reports whether err looks like a passing network fault that one
// more attempt could clear: a timeout, a reset, or a connection closed before
// anything was said. Refusals and non-SSH replies are not transient.
func transient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || neterr.IsReset(err) ||
		errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// pause waits d or until ctx ends; it reports whether the wait completed.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func backoff(attempt int) time.Duration { return time.Duration(attempt+1) * 250 * time.Millisecond }
