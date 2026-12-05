[README](../README.md) · [Documentation](../README.md#documentation)

# Development

```
go vet ./... && go test -race ./...
PQPROBE_OPENSSL=/opt/homebrew/bin/openssl PQPROBE_SSHD=/usr/sbin/sshd go test -race -count=1 ./...
go test ./internal/rawtls/ -run '^$' -fuzz '^FuzzHandshake$' -fuzztime 60s     # one fuzz target at a time
govulncheck ./...
go build -ldflags "-X main.version=$(git describe --tags --always 2>/dev/null || echo dev)" -o pqprobe ./cmd/pqprobe
```

`go.mod` requires **Go 1.26.10 or later**; build releases with Go 1.27 or later, which adds ML-DSA signature verification (TLS CertificateVerify, chain trust, and SSH `ssh-mldsa44-ed25519` host keys). govulncheck reports no vulnerabilities for a Go 1.27.4 build. pqprobe parses certificates, TLS records and XML from servers it does not control, and govulncheck (2026-12-04) reports 22 standard-library vulnerabilities reachable from pqprobe's code in Go 1.26.0 (crypto/x509, crypto/tls, encoding/asn1, encoding/xml, html/template among them), all fixed by 1.26.10; the third-party modules (cobra, zerolog, x/net) have none.

Fuzz targets: `rawtls` (FuzzHandshake: arbitrary server bytes against the raw engine, which must never report a verified handshake; FuzzProbeVersion; FuzzParsers), `sshprobe` (FuzzParseKexInit, FuzzReadPacket, FuzzKexReply: a fuzzed reply must never verify; FuzzVerifyHostSignature; FuzzKnownHosts), `starttls` (FuzzUpgrade: arbitrary server dialogue for every protocol), `certinfo` (FuzzAnalyze), `input` (FuzzParseTarget, FuzzParseList, FuzzParseNmap) and `wgcheck` (FuzzParseConf: no PSK in the report; FuzzParseDump).

`PQPROBE_OPENSSL` names an OpenSSL 3.5+ binary (the tests start `openssl s_server` as an independent implementation of the groups, `MLKEM512`, HelloRetryRequest and ML-DSA). `PQPROBE_SSHD` names an `sshd` that supports the hybrids; the tests start it unprivileged on 127.0.0.1. Both are skipped when unset. With the OpenSSH 10.5p1 `sshd` of macOS, four `mlkem1024nistp384-sha384` oracle subtests skip because that build lacks the method. The ML-DSA host-key oracle test makes its key with `ssh-keygen -t mldsa44-ed25519` and is skipped when that `ssh-keygen` cannot.
CI (`.github/workflows/ci.yml`, on every push and pull request and nightly) runs:

- gofmt, `go mod tidy -diff`, vet and the race tests on Ubuntu and macOS with Go 1.26.x (the `go.mod` minimum, no ML-DSA verifier) and 1.27.x, and the tests on Windows with Go 1.27.x;
- **interop**: the oracle tests (`TestOpenSSL*`, `TestOracle*`) on macOS against the current Homebrew `openssl@4` and `openssh` (`PQPROBE_OPENSSL`, `PQPROBE_SSHD`, `PQPROBE_SSHKEYGEN`). A top-level oracle test that skips fails the job, so a feature the installed versions lack is noticed; skipped subtests (such as `mlkem1024nistp384-sha384`) are listed;
- staticcheck, govulncheck and a cross-build of every release target.

The nightly run picks up new Go vulnerabilities and new OpenSSL and OpenSSH releases.

Releases: pushing a `v*` tag runs `.github/workflows/release.yml`, which tests, cross-builds with Go 1.27.x (`CGO_ENABLED=0`, `-trimpath`, version from the tag), packs each binary with `LICENSE` and `README.md`, writes `SHA256SUMS`, attests build provenance for every archive and creates the GitHub release. The actions are pinned to commit SHAs.

Layout: `cmd/pqprobe`, `internal/{certinfo,check,cli,dial,explain,input,localcheck,policy,rawtls,safetext,score,sshprobe,starttls,sysrun,tlsprobe,wgcheck}`. Probes take a dialer or a command runner so they are tested against local fake servers.

Lab write-up of the WireGuard + Rosenpass setup pqprobe was built against: [labs/pq-wireguard-rosenpass.md](labs/pq-wireguard-rosenpass.md).
