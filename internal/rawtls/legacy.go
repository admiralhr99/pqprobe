package rawtls

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"time"
)

// Pre-TLS-1.3 protocol versions.
const (
	VersionSSL30 uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
)

// VersionName returns a readable protocol version.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL30:
		return "SSL 3.0"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case versionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// LegacyOutcome is the server's answer to a pre-TLS-1.3 ClientHello.
type LegacyOutcome struct {
	Accepted      bool   // the ServerHello names exactly the requested version
	ServerVersion uint16 // version in the ServerHello, 0 if none arrived
	Suite         uint16
	Alert         *Alert
	RTT           time.Duration
}

// legacySuites is a broad CBC/GCM set so that servers with old configurations
// still find something to agree on; only the ServerHello is read.
var legacySuites = []uint16{
	0xc030, 0xc02f, 0xc028, 0xc027, 0xc014, 0xc013, 0xc00a, 0xc009,
	0x009d, 0x009c, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a,
	0x00ff, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
}

func buildLegacyHello(version uint16, serverName string, random [32]byte) []byte {
	var b builder
	b.u8(hsClientHello)
	b.vec24(func() {
		b.u16(version)
		b.raw(random[:])
		b.vec8(func() {})
		b.vec16(func() {
			for _, s := range legacySuites {
				b.u16(s)
			}
		})
		b.vec8(func() { b.u8(0) })
		// SSL 3.0 has no extensions field (RFC 5746 uses TLS_EMPTY_RENEGOTIATION_INFO_SCSV
		// in the cipher suite list instead); strict SSL 3.0 servers reject trailing extensions.
		if version > VersionSSL30 {
			b.vec16(func() {
				if serverName != "" {
					b.ext(extServerName, func() {
						b.vec16(func() {
							b.u8(0)
							b.vec16(func() { b.raw([]byte(serverName)) })
						})
					})
				}
				b.ext(extSupportedGroups, func() {
					b.vec16(func() {
						for _, g := range []uint16{GroupSecp256r1, GroupSecp384r1, GroupSecp521r1, GroupX25519} {
							b.u16(g)
						}
					})
				})
				b.ext(extECPointFormats, func() { b.vec8(func() { b.u8(0) }) })
				b.ext(extExtendedMS, func() {})
				if version >= VersionTLS12 {
					b.ext(extSigAlgs, func() {
						b.vec16(func() {
							for _, s := range DefaultSigAlgs {
								b.u16(s)
							}
						})
					})
				}
				b.ext(extRenegotiation, func() { b.vec8(func() {}) })
			})
		}
	})
	return b.b
}

// ProbeVersion sends a ClientHello that names exactly version and reports
// whether the server answers with a ServerHello for that version. Only the
// ServerHello is read; no handshake is completed.
func ProbeVersion(conn net.Conn, version uint16, serverName string) (*LegacyOutcome, error) {
	out := &LegacyOutcome{}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return out, err
	}
	recVer := VersionTLS10
	if version == VersionSSL30 {
		recVer = VersionSSL30
	}
	start := time.Now()
	if _, err := conn.Write(tlsRecord(recHandshake, recVer, buildLegacyHello(version, serverName, random))); err != nil {
		return out, err
	}
	br := bufio.NewReader(conn)
	var hsBuf []byte
	for i := 0; i < 8; i++ {
		typ, _, body, err := readRecord(br)
		if err != nil {
			return out, err
		}
		if out.RTT == 0 {
			out.RTT = time.Since(start)
		}
		switch typ {
		case recAlert:
			a, err := parseAlert(body)
			if err != nil {
				return out, err
			}
			out.Alert = a
			return out, nil
		case recHandshake:
			hsBuf = append(hsBuf, body...)
			if len(hsBuf) < 4 {
				continue
			}
			if hsBuf[0] != hsServerHello {
				return out, errors.New("first handshake message is not a ServerHello")
			}
			n := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if n > maxHandshakeMsg {
				return out, errors.New("ServerHello length is implausible")
			}
			if len(hsBuf) < 4+n {
				continue
			}
			sh, err := parseServerHello(hsBuf[4 : 4+n])
			if err != nil {
				return out, err
			}
			out.ServerVersion, out.Suite = sh.version, sh.suite
			if sh.selVersion == versionTLS13 {
				out.ServerVersion = versionTLS13
			}
			out.Accepted = out.ServerVersion == version
			return out, nil
		}
	}
	return out, errors.New("no ServerHello or alert in the first records")
}
