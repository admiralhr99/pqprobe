package neterr

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

func wrap(err error) error {
	return fmt.Errorf("probe: %w", &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", err)})
}

func TestResetAndRefused(t *testing.T) {
	for _, c := range []struct {
		name           string
		err            error
		goos           string
		reset, refused bool
	}{
		{"unix reset", wrap(syscall.ECONNRESET), "linux", true, false},
		{"unix abort", wrap(syscall.ECONNABORTED), "darwin", true, false},
		{"unix refused", wrap(syscall.ECONNREFUSED), "linux", false, true},
		{"winsock reset", wrap(syscall.Errno(10054)), "windows", true, false},
		{"winsock abort", wrap(syscall.Errno(10053)), "windows", true, false},
		{"winsock refused", wrap(syscall.Errno(10061)), "windows", false, true},
		{"winsock numbers mean nothing elsewhere", wrap(syscall.Errno(10054)), "linux", false, false},
		{"end of file", io.EOF, "windows", false, false},
		{"plain error", errors.New("connection reset by peer"), "linux", false, false},
		{"nil", nil, "windows", false, false},
	} {
		if got := isReset(c.err, c.goos); got != c.reset {
			t.Errorf("%s: isReset = %v", c.name, got)
		}
		if got := isRefused(c.err, c.goos); got != c.refused {
			t.Errorf("%s: isRefused = %v", c.name, got)
		}
	}
}

// A real refused connection is recognised on the platform the test runs on.
func TestRealRefusal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	_, err = net.Dial("tcp", addr)
	if err == nil {
		t.Skip("something listens on the closed port")
	}
	if !IsRefused(err) {
		t.Fatalf("not recognised as refused: %v", err)
	}
}
