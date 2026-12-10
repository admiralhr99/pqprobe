package tlsprobe

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/admiralhr99/pqprobe/internal/check"
	"github.com/admiralhr99/pqprobe/internal/starttls"
)

// These oracle tests run tlsprobe.Probe with STARTTLS against real daemons
// (Postfix for SMTP, PostgreSQL for Postgres). They run when the matching
// environment variable gives a host:port address, e.g.:
//
//	PQPROBE_STARTTLS_SMTP=127.0.0.1:25 go test -v -run TestStartTLSOracle ./internal/tlsprobe/
//	PQPROBE_STARTTLS_POSTGRES=127.0.0.1:5432 go test -v -run TestStartTLSOracle ./internal/tlsprobe/

func startTLSOracleTarget(t *testing.T, envVar string) (string, int) {
	t.Helper()
	addr := os.Getenv(envVar)
	if addr == "" {
		t.Skipf("%s is not set", envVar)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("%s=%q: %v", envVar, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("%s=%q: invalid port: %v", envVar, addr, err)
	}
	return host, port
}

func runStartTLSOracle(t *testing.T, envVar string, proto starttls.Protocol) {
	t.Helper()
	host, port := startTLSOracleTarget(t, envVar)
	r := Probe(context.Background(), Options{
		Host:      host,
		Port:      port,
		Timeout:   10 * time.Second,
		Dialer:    &net.Dialer{},
		Profile:   ProfileStandard,
		StartTLS:  proto,
		PerTarget: 2,
	})
	if res := r.Find("TLS-STARTTLS"); res == nil || res.Status != check.Pass {
		t.Fatalf("TLS-STARTTLS = %+v; results = %+v", res, r.Results)
	}
	if res := r.Find("TLS-13"); res == nil || res.Status != check.Pass {
		t.Fatalf("TLS-13 = %+v; results = %+v", res, r.Results)
	}
	if res := r.Find("TLS-CERT-CHAIN"); res == nil || res.Status == check.Unknown {
		t.Errorf("TLS-CERT-CHAIN = %+v; expected certificate inspection to succeed", res)
	}
	if r.Posture == check.PostureUnknown {
		t.Errorf("posture = unknown against real %s daemon; results = %+v", proto, r.Results)
	}
}

func TestStartTLSOracleSMTP(t *testing.T) {
	runStartTLSOracle(t, "PQPROBE_STARTTLS_SMTP", starttls.SMTP)
}

func TestStartTLSOraclePostgres(t *testing.T) {
	runStartTLSOracle(t, "PQPROBE_STARTTLS_POSTGRES", starttls.Postgres)
}

// xrdp answers the X.224 Connection Request with RDP_NEG_RSP selecting TLS.
func TestStartTLSOracleRDP(t *testing.T) {
	runStartTLSOracle(t, "PQPROBE_STARTTLS_RDP", starttls.RDP)
}
