package starttls

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// Whatever a server answers during the dialogue, Upgrade returns: an error or
// success, never a hang past its deadline and never a panic.
func FuzzUpgrade(f *testing.F) {
	f.Add([]byte("220 mx ESMTP\r\n250-mx\r\n250 STARTTLS\r\n220 go ahead\r\n"), uint8(0))
	f.Add([]byte("* OK ready\r\n* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK done\r\na2 OK begin\r\n"), uint8(1))
	f.Add([]byte("+OK ready\r\n+OK\r\nSTLS\r\n.\r\n+OK begin\r\n"), uint8(2))
	f.Add([]byte("220 ftp\r\n234 AUTH TLS ok\r\n"), uint8(3))
	f.Add([]byte("S"), uint8(4))
	f.Add([]byte("220-\r\n220-\r\n"), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, which uint8) {
		ps := Protocols()
		p := ps[int(which)%len(ps)]
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			go func() { _, _ = io.Copy(io.Discard, s) }()
			_, _ = s.Write(data)
		}()
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = Upgrade(ctx, c, p, "")
	})
}
