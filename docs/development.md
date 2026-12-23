[README](../README.md) · [Documentation](../README.md#documentation)

# Development

```
go vet ./... && go test -race ./...
PQPROBE_OPENSSL=/opt/homebrew/bin/openssl PQPROBE_SSHD=/usr/sbin/sshd go test -race -count=1 ./...
go test ./internal/rawtls/ -run '^$' -fuzz '^FuzzHandshake$' -fuzztime 60s     # one fuzz target at a time
govulncheck ./...
go build -ldflags "-X main.version=$(git describe --tags --always 2>/dev/null || echo dev)" -o pqprobe ./cmd/pqprobe
```

`go.mod` requires **Go 1.27.5 or later** (the release that fixes GO-2026-7038 in `encoding/json`; CI's govulncheck fails on an older standard library, and every setup-go step uses `check-latest` so a runner's cached older patch release is not used). It also sets `godebug tlsdemote256ecc=0`: crypto/tls ignores the order of `Config.CurvePreferences`, and from Go 1.27.5 its default ranks P-384 and P-521 ahead of X25519 and P-256, so without it the TLS 1.2 probe would offer a different order than a browser and could be rated on a group no browser ends up with. `TestProbeTLS12OffersTheModernGroupOrder` checks the order on the wire. Go 1.27 adds ML-DSA (`crypto/mldsa`, and ML-DSA keys in `crypto/x509`), which pqprobe uses for TLS CertificateVerify, chain trust and SSH host keys. pqprobe parses certificates, TLS records and XML from servers it does not control, so build with the latest patch release; govulncheck reports no vulnerabilities for a Go 1.27.4 build, and the third-party modules (cobra, zerolog, x/net) have none.

Fuzz targets: `rawtls` (FuzzHandshake: arbitrary server bytes against the raw engine, which must never report a verified handshake; FuzzProbeVersion; FuzzParsers, which includes the QUIC, Retry and compressed-certificate parsers; FuzzQUICInitial: server datagrams against the QUIC Initial decoder), `sshprobe` (FuzzParseKexInit, FuzzReadPacket, FuzzKexReply: a fuzzed reply must never verify, for every hybrid including sntrup761; FuzzVerifyHostSignature; FuzzKnownHosts), `starttls` (FuzzUpgrade: arbitrary server dialogue for every protocol), `certinfo` (FuzzAnalyze), `input` (FuzzParseTarget, FuzzParseList, FuzzParseNmap) and `wgcheck` (FuzzParseConf: no PSK in the report; FuzzParseDump).

`PQPROBE_OPENSSL` names an OpenSSL 3.5+ binary (the tests start `openssl s_server` as an independent implementation of the groups, `MLKEM512`, HelloRetryRequest and ML-DSA). `PQPROBE_SSHD` names an `sshd` that supports the hybrids; the tests start it unprivileged on 127.0.0.1. Both are skipped when unset. With the OpenSSH 10.5p1 `sshd` of macOS, four `mlkem1024nistp384-sha384` oracle subtests skip because that build lacks the method. The ML-DSA host-key oracle test makes its key with `ssh-keygen -t mldsa44-ed25519` and is skipped when that `ssh-keygen` cannot.
CI (`.github/workflows/ci.yml`, on every push and pull request and nightly) runs:

- gofmt, `go mod tidy -diff`, vet and the tests (with the race detector, except on Windows) on Ubuntu, macOS and Windows with Go 1.27.x;
- **interop**: the oracle tests (`TestOpenSSL*`, `TestOracle*`) on macOS against the current Homebrew `openssl@4` and `openssh` (`PQPROBE_OPENSSL`, `PQPROBE_SSHD`, `PQPROBE_SSHKEYGEN`). A top-level oracle test that skips fails the job, so a feature the installed versions lack is noticed; skipped subtests (such as `mlkem1024nistp384-sha384`) are listed;
- **vpn-interop**: six OpenVPN servers from the runner's Ubuntu package (2.7.0 with OpenSSL 3.5 on Ubuntu 26.04) on loopback (plain, `tls-auth`, `tls-crypt` and `tls-crypt-v2` over UDP, plain and `tls-crypt` over TCP; `internal/openvpn/testdata/lab.sh` starts them) probed by `TestLabServers` (`PQPROBE_OPENVPN_LAB`), which must see `X25519MLKEM768` in every mode (`PQPROBE_OPENVPN_GROUP`), and Ubuntu's strongSwan (6.0.4), probed by `TestIKEOracle` (`PQPROBE_IKE`): when `swanctl --list-algs` lists ML-KEM the responder offers `x25519-ke1_mlkem768` and the expected mode is `hybrid-preferred`, otherwise it offers classical proposals and the mode is `classical-only` (`PQPROBE_IKE_MODE`). A skipped top-level test fails the job. On a system whose OpenVPN links an older OpenSSL, the lab script's second argument puts an OpenSSL 3.5 build on `LD_LIBRARY_PATH`.
- **starttls-interop**: the Ubuntu packages of Postfix, PostgreSQL and xrdp with TLS on loopback, probed end to end by `TestStartTLSOracle*` (`PQPROBE_STARTTLS_SMTP`, `PQPROBE_STARTTLS_POSTGRES`, `PQPROBE_STARTTLS_RDP`, each a `host:port`); a top-level skip fails the job;
- staticcheck, govulncheck, a cross-build of every release target, a schema check of `--format cbom` and a dry run of the release SBOMs. `TestCBOMSample` writes sample CBOMs in both versions (with `PQPROBE_CBOM_OUT` set to a directory; one sample names every algorithm pqprobe classifies). `check-jsonschema` validates them against the official CycloneDX 1.7.2 schema, with `cryptography-defs.schema.json` where the algorithm-family and curve lists live, and against the 1.6 schema; both come from pinned commits and are checked against their SHA-256. A deliberately invalid family must then fail, so the cross-file lists are known to be enforced. The SBOM dry run makes the five release SBOMs with cyclonedx-gomod and validates them the same way;

The nightly run picks up new Go vulnerabilities and new OpenSSL and OpenSSH releases.

Releases: pushing a `v*` tag runs `.github/workflows/release.yml`, which tests, cross-builds with Go 1.27.x (`CGO_ENABLED=0`, `-trimpath`, version from the tag), packs each binary with `LICENSE` and `README.md`, makes a CycloneDX 1.7 SBOM of each build with cyclonedx-gomod 1.12.0 (`app` mode for that GOOS/GOARCH, with the Go standard library and detected licenses) and validates it, writes `SHA256SUMS` over archives and SBOMs, attests build provenance for every file and an SBOM attestation for every archive and creates the GitHub release. The actions are pinned to commit SHAs.

Layout: `cmd/pqprobe`, `internal/{certinfo,check,cli,dial,explain,input,localcheck,policy,rawtls,safetext,score,sshprobe,starttls,sysrun,tlsprobe,wgcheck}`. Probes take a dialer or a command runner so they are tested against local fake servers.

Lab write-up of the WireGuard + Rosenpass setup pqprobe was built against: [labs/pq-wireguard-rosenpass.md](labs/pq-wireguard-rosenpass.md).
