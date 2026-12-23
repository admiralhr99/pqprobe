# pqprobe

[![ci](https://github.com/admiralhr99/pqprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/admiralhr99/pqprobe/actions/workflows/ci.yml)

Read-only post-quantum (PQ) status checker for **TLS** (including STARTTLS), **SSH**, **WireGuard**, **OpenVPN** and **IKEv2/IPsec**, plus a check of the local machine.
One static Go binary, no credentials, no agents. No probe authenticates or sends application data: TLS probes end at the handshake, STARTTLS stops at the upgrade, the SSH confirming exchange is dropped before NEWKEYS, OpenVPN probes stop at the TLS handshake inside the control channel, and IKE probes at IKE_SA_INIT.

Every report keeps two things apart: the **posture** rates key exchange (what protects recorded traffic against a future quantum attacker), and **auth** rates how the server proves who it is (certificate chain, host keys), which a hybrid key exchange does not change. Every result says how strong its evidence is. pqprobe checks network protocols and local configuration; it is not a full cryptographic inventory (see [Limits](#limits)).

```
$ pqprobe tls cloudflare.com --score
== tls  cloudflare.com:443  [posture: pq]
   mode=hybrid-preferred  fallback=classical-accepted  auth=classical
  score: 50/100 (C)
    Key exchange              45/45  X25519MLKEM768 negotiated (post-quantum)
    Protocol                   5/15  TLS 1.3, TLS 1.0/1.1 still accepted
    Certificate chain          0/28  weakest non-root link ECDSA-P-256 (non-cnsa-ecc); ECDSA P-256 CA WE1 (Apple and ...
    Leaf lifetime              0/12  91 days; not awarded for an invalid, weak or P-256 CA chain
  PASS  TLS-13                     TLS 1.3 - classical control handshake (cipher TLS_AES_128_GCM_SHA256)
  PASS  TLS-KEX-X25519MLKEM768     X25519MLKEM768 hybrid group - accepted
  INFO  TLS-KEX-SECP384R1MLKEM1024 SecP384r1MLKEM1024 hybrid group - not supported (optional; ...
  PASS  TLS-GROUP-PREF             Group preference when a client offers X25519MLKEM768 and x25519 - ...
  PASS  TLS-HRR                    HelloRetryRequest upgrade to X25519MLKEM768 (client lists it but sends only ...
  WARN  TLS-10-ACCEPTED            TLS 1.0 accepted - the server answered a TLS 1.0 hello with a TLS 1.0 ServerHello; ...
  ...
  note: control: cloudflare.com completed an X25519MLKEM768 handshake from this network, so negative results are attributed to the targets
summary: 1 pq, 0 partial, 0 classical, 0 unknown
```

## Install

```
CGO_ENABLED=0 go install github.com/admiralhr99/pqprobe/cmd/pqprobe@latest
```

Needs Go 1.27.5 or later (1.27.5 fixes GO-2026-7038, a CPU and memory exhaustion in `encoding/json`); with an older `go` (1.21 and later) the default `GOTOOLCHAIN=auto` makes the go command download it. Go 1.27 brings the ML-DSA verifier pqprobe uses for TLS CertificateVerify, certificate chains and SSH `ssh-mldsa44-ed25519` host keys, so every build verifies them. `CGO_ENABLED=0` gives the static binary; without it a Linux build links the system resolver. `pqprobe --version` prints the module version it was installed at.

Prebuilt binaries for Linux, macOS (amd64, arm64) and Windows (amd64) are on the [Releases](https://github.com/admiralhr99/pqprobe/releases) page. Each archive comes with a CycloneDX 1.7 SBOM (`pqprobe_<version>_<os>_<arch>.cdx.json`: the modules that build links, with the Go standard library, made by cyclonedx-gomod), and each release has a `SHA256SUMS` file, a GitHub build provenance attestation and an SBOM attestation per archive:

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify pqprobe_<version>_linux_amd64.tar.gz -R admiralhr99/pqprobe
gh attestation verify pqprobe_<version>_linux_amd64.tar.gz -R admiralhr99/pqprobe --predicate-type https://cyclonedx.org/bom
```

pqprobe is developed on macOS and Linux, and CI runs the test suite on Windows too. The Windows build runs the network probes (`tls`, `ssh`, `scan`) and `explain`; `wireguard live` and `local` call Unix tools and were not tested there.


### Updating

```
pqprobe update            # or: pqprobe -update
pqprobe update --check    # only report whether a newer release exists
pqprobe update --attest   # also verify the build provenance (needs the GitHub CLI)
```

`update` replaces the running binary with the latest release for its platform. The archive must match the release's `SHA256SUMS` and GitHub's asset digest, and the new binary must run and print the release's version before it replaces the old one; on Windows the old one is kept as `pqprobe.exe.old`. `--attest` also runs `gh attestation verify` on the archive. `--force` reinstalls the same version or replaces a development build. `GITHUB_TOKEN` or `GH_TOKEN`, when set, goes to the GitHub API only (for its rate limit); `HTTPS_PROXY`, `--socks5` and `ALL_PROXY` are honoured. A binary in a directory you cannot write to, such as `/usr/local/bin`, needs `sudo pqprobe update`. Versions up to v0.9.0 have no `update` command: install a newer release once by hand.

## Quick start

```
pqprobe tls example.com                         # TLS: groups, mode, certificates
pqprobe tls example.com --score                 # plus the 100-point rating
pqprobe tls --starttls smtp mail.example.com:587
pqprobe ssh example.com                         # SSH: KEX, confirming exchange, host key vs known_hosts
pqprobe scan -i targets.txt --format html -o report.html
pqprobe wireguard conf /etc/wireguard/wg0.conf
sudo pqprobe wireguard live wg0 --watch 150s    # is the PSK rotated (Rosenpass, NetBird)?
pqprobe local --sshd                            # this machine's ssh client and sshd
pqprobe explain TLS-MODE                        # what a result means and how to fix it
```

## What it checks

| Command | Checks | Needs |
|---|---|---|
| `pqprobe tls <host[:port]>...` | TLS 1.3 hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and pure ML-KEM groups (`MLKEM768`; thorough adds `MLKEM1024` and `MLKEM512`), the obsolete `X25519Kyber768Draft00` (thorough), what a default client negotiates, the server's **mode** (hybrid-preferred, hybrid-required, ...), group preference, HelloRetryRequest upgrade, TLS 1.0-1.2 acceptance, **static RSA key exchange**, ML-DSA authentication, large-ClientHello middlebox detection, certificate chain tiers and lifetime, and (thorough) hybrid key exchange over QUIC/HTTP3. `--starttls smtp\|imap\|pop3\|ftp\|postgres\|rdp` upgrades in-band first (RDP: the X.224 negotiation that comes before TLS) | network |
| `pqprobe ssh <host[:port]>...` | PQ hybrids in the server's KEXINIT, a **confirming exchange** per hybrid (proves it works when the host-key signature can be verified, not only that it is listed), the received host key against `known_hosts`, what stock OpenSSH generations negotiate, PQ host-key names, strict KEX | network |
| `pqprobe scan [target]... [-i FILE] [--nmap FILE]` | A mixed list of TLS, STARTTLS, SSH, OpenVPN (`openvpn://`, `openvpn+tcp://`, port 1194) and IKE (`ike://`, ports 500 and 4500) targets from arguments, a target file (optional SNI column) or the XML of `nmap -oX` (UDP `openvpn` and `isakmp` ports included) | network |
| `pqprobe openvpn <file>... [--live]` | OpenVPN configs and client profiles: `tls-groups`, TLS versions, `tls-auth`/`tls-crypt`/`tls-crypt-v2`, data-channel ciphers, certificate keys, file permissions (**never prints key material**). `--live` runs the TLS probes inside the server's OpenVPN control channel with the profile's keys; `openvpn://` and `openvpn+tcp://` targets reach servers without `tls-auth`/`tls-crypt` ([docs/openvpn.md](docs/openvpn.md)) | file; `--live`: network |
| `pqprobe ike <host[:port]>...` | IKEv2 responders (UDP 500, 4500): ML-KEM as an additional key exchange (RFC 9370, `ke1_mlkem768`), what an initiator offering it first gets, the mode, pure ML-KEM (thorough), IKE_INTERMEDIATE, fragmentation, USE_PPK; IKE_SA_INIT only, nothing authenticates ([docs/ike.md](docs/ike.md)) | network (UDP) |
| `pqprobe wireguard conf <file>...` | `wg-quick` configs: PSK present / valid / non-zero / not reused / not equal to a key / no obvious pattern, Rosenpass hooks, file permissions. **Never prints key material** | file |
| `pqprobe wireguard live [iface\|all] [--watch 150s]` | Running interfaces via `wg show dump`: PSK active per peer, handshake age, PSK **rotation** by hashing PSK samples, and the rosenpass process or NetBird agent that feeds the interface (command line, config, `netbird status`) | root, `wg` |
| `pqprobe local [--ssh-host H] [--sshd]` | Local `ssh` client: PQ KEX support and the effective `KexAlgorithms` order (`ssh -G`), PQ key types; OpenSSH / OpenSSL / Go / Tailscale versions against the releases that enable PQ; Tailscale hybrid handshakes per peer (experimental). With `--sshd`: the SSH server's effective configuration (`sshd -T`). macOS-aware fixes ([docs/local.md](docs/local.md)) | local tools (`--sshd`: usually root) |
| `pqprobe explain [ID]` | What a result ID means, how to fix it (nginx, Go, OpenSSL, sshd snippets) and what the check cannot tell; no ID lists them all | none |
| `pqprobe update [--check] [--attest] [--force]` | Replace the binary with the latest release for this platform (also `pqprobe -update`): checksum-verified, and the new binary must run before it replaces the old one ([Updating](#updating)) | network |

Global flags (every command accepts them): `--format text|json|jsonl|csv|html|cbom|sarif` (`--json` is an alias for `--format json`), `--cbom-version 1.7|1.6`, `--sarif-file FILE`, `-o FILE`, `--fail-on classical|partial|unknown|none`, `--policy default|cnsa`, `--timeout` (per connection attempt, dial and handshake included; 8 s, 15 s for STARTTLS targets), `--socks5 host:port` (or `ALL_PROXY`), `--color auto|always|never` (the text report is coloured on a terminal; `NO_COLOR` turns it off), `-v`.
Probe flags:

- `tls`, `ssh`, `ike`, `openvpn` and `scan`: `--profile quick|standard|thorough`, `--require hybrid|pq-only|cnsa2` (`hybrid` and `pq-only` gate TLS, OpenVPN and IKE targets, `cnsa2` gates TLS, SSH and IKE), `--concurrency N`, `--retries N` (extra attempts after a timeout, reset or early close; default 1, so up to 2 connections per probe), `--all-ips`.
- `tls`, `openvpn` and `scan`: `--per-target N`, `--score`, `--ca-cert FILE` (extra roots, added to the system ones); `tls` and `scan`: `--sni NAME`, `--control-host H` (repeat or comma-separate; default `cloudflare.com,www.google.com`), `--no-control`, `--helo NAME`.
- `ssh` and `scan`: `--known-hosts FILE` (default: those of ssh's default files that exist, `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`, `/etc/ssh/ssh_known_hosts`, `/etc/ssh/ssh_known_hosts2`; `none` turns it off).
- `--starttls PROTO` is on `tls`; `scan` takes the protocol in the target. `-i FILE` and `--nmap FILE` are on `scan`.
- `local`: `--ssh-host H`, `--sshd`, `--sshd-config FILE`, `--sshd-match user=U,host=H,addr=A` (either of the last two implies `--sshd`).
- `openvpn`: `--live`.

## Reading the results

Statuses: `pass`, `fail`, `warn`, `info`, `unknown`. **`unknown` never counts as a pass**, and a timeout, reset or unreachable host is never reported as "missing". The raw error is printed next to every `unknown` and `fail` so the classification can be checked.

Postures (one per target, key exchange only): `pq`, `partial` (PQ available but not preferred, only some peers, or a static WireGuard PSK), `classical`, `unknown`.

Auth (one per TLS, SSH, sshd, OpenVPN, WireGuard and Tailscale report; IKE reports stay `unknown`; `auth=` in text, `auth` in JSON and CSV): `pq` (what a default client gets is post-quantum: a post-quantum chain end to end, or only post-quantum host keys), `pq-available` (a post-quantum option exists, such as an ML-DSA certificate for clients that ask, but default clients get classical), `classical`, `unknown`. Auth never changes the posture or an exit code: signatures cannot be attacked retroactively, so it is migration lead time, not harvest-now-decrypt-later. WireGuard and Tailscale are always `classical` (Curve25519 node keys). For SSH, `pq-available` means stock OpenSSH clients still authenticate the server classically: OpenSSH 10.6 lists its ML-DSA host key last ([docs/ssh.md](docs/ssh.md)).

Evidence: every result says how it was established, strongest first: `completed_handshake` (the handshake or the signed SSH exchange verified), `server_key_share`, `hello_retry_request`, `sa_selected` (an IKEv2 responder chose the transform), `advertised`, and for negatives `controlled_comparison` or `server_alert`. A refusal counts against a server only when a comparable handshake with the same server completed in the same run; timeouts, resets and unreachable hosts are always `unknown`. The text report shows the evidence on weak passes; `-v`, JSON, CSV and HTML show it on every result. Details: [docs/tls.md](docs/tls.md#inconclusive-is-not-negative).

Exit codes: `0` ok, `1` error, `2` a posture hit the `--fail-on` threshold or a `--require` was not met, `3` could not confirm (a target was `unknown` while `--fail-on` is active, or a `--require` could not be decided; an unreachable host can never pass a gate silently). Thresholds: `classical`, `partial`, `unknown`, `none` (default, never fails). An interrupted scan says how many targets were probed and that the report is partial.

```
pqprobe --fail-on classical scan example.com:443 example.com:22      # CI gate on posture
pqprobe --require hybrid --format html -o report.html scan -i targets.txt
```

## Output

`--format text|json|jsonl|csv|html|cbom|sarif` (`--json` is short for `--format json`) and `-o FILE`. `sarif` is SARIF 2.1.0 for GitHub code scanning ([docs/output.md](docs/output.md#sarif)). `cbom` is a CycloneDX 1.7 cryptographic bill of materials (`--cbom-version 1.6` for older tools), checked against the official schemas in CI. The HTML report is one self-contained file (inline CSS, no JavaScript, a `default-src 'none'` CSP). Text that a server controls (banners, certificate names, error strings) is cleaned of control, bidirectional and zero-width characters before any format is written, CSV cells are neutralised against formula injection, and what a server can make pqprobe hold in memory is bounded. Target syntax (`host[:port[:service]]`, URLs, `-i FILE`, `nmap -oX`), the formats and the hardening in detail: [docs/output.md](docs/output.md).

## Documentation

| Page | Covers |
|---|---|
| [docs/tls.md](docs/tls.md) | Probes and profiles, groups and code points, mode and fallback, when a refusal counts, STARTTLS, certificates, `--score`, `--require` |
| [docs/ssh.md](docs/ssh.md) | KEXINIT, the confirming exchange, host-key verification (including ML-DSA), `known_hosts` |
| [docs/wireguard.md](docs/wireguard.md) | PSK rules, Rosenpass and NetBird rotation, Tailscale |
| [docs/openvpn.md](docs/openvpn.md) | OpenVPN: the local build, the config audit, live probes through the control channel |
| [docs/ike.md](docs/ike.md) | IKEv2: ML-KEM additional key exchanges, the probes, half-open limits |
| [docs/local.md](docs/local.md) | `pqprobe local`, macOS notes, the `--sshd` audit |
| [docs/output.md](docs/output.md) | Targets, formats, output hardening, resource bounds |
| [docs/nsa-advisory.md](docs/nsa-advisory.md) | The NSA advisory of 2026-12-02, the advisory-only checks, `--policy cnsa` |
| [docs/reference.md](docs/reference.md) | Minimum versions that enable PQ, glossary, sources |
| [docs/development.md](docs/development.md) | Tests, OpenSSL/OpenSSH oracles, fuzzing, release builds |
| [docs/labs/pq-wireguard-rosenpass.md](docs/labs/pq-wireguard-rosenpass.md) | Lab: WireGuard with a Rosenpass-rotated PSK |

## Limits

- It tests what the endpoint does for an unauthenticated client. For REALITY-style setups the TLS probe sees the camouflage target's behaviour, not the inner proxy handshake. `--sni` sets the name for IP targets and fronted setups.
- Probes describe the network path from where pqprobe runs. HelloRetryRequest and large-ClientHello results can differ for clients on another path, and a TLS-intercepting network can fake refusals (the control endpoint exists to notice that).
- `MLKEM512` and `X25519Kyber768Draft00` are probe-only: the evidence is a ServerHello with a share of the right size, not a completed handshake (see [Groups](docs/tls.md#groups)). The draft's share layout follows its draft text and was accepted by two live Cloudflare hosts; no other implementation was tested.
- The SSL 3.0 hello carries no SNI, so on a server with several virtual hosts the answer may come from the default one.
- The ML-DSA probe follows `draft-ietf-tls-mldsa` code points, which may change before the RFC: a server built against another draft would refuse it. Tested against OpenSSL 4.1.0 only (handshake, and the ML-DSA-65 CertificateVerify signature with Go 1.27's `crypto/mldsa`).
- SSH: KEXINIT lists what the server **offers**, not what a given client negotiates. `mlkem1024nistp384-sha384` is unverified against a real server; certificates and SHA-1 `ssh-rsa` host keys are not verified (the result is `pass` with evidence `server_key_share`). A KEX name containing `mlkem`, `sntrup`, `kyber` or `ntruprime` is recognized as PQ by its name; only the ML-KEM hybrids and `sntrup761x25519-sha512` in [docs/ssh.md](docs/ssh.md) are exchange-tested.
- QUIC: `TLS-QUIC-PQ` stops at the server's Initial ServerHello (evidence `server_key_share` or `hello_retry_request`, not a verified Finished), probes the target's own port number over UDP, QUIC v1 only, and is not run through a proxy.
- STARTTLS: checked against a few public SMTP, IMAP, POP3, FTP and PostgreSQL servers ([docs/tls.md](docs/tls.md#starttls)), and on every CI run against real Postfix, PostgreSQL and xrdp daemons with TLS enabled.
- `wireguard live` needs root. Rotation is covered by tests and the lab ([docs/wireguard.md](docs/wireguard.md)); the NetBird status check has not met a live NetBird node.
- The Tailscale check reads each peer's `LastProtocol` (1.106.6+) or `Protocol` (1.106.4+) from `tailscale status --json`, as Tailscale's source names them; it has not been run against a live node with a hybrid session, and Headscale is not checked.
- OpenVPN does not forward a refused handshake's TLS alert, so over `--live` and `openvpn://` what the server refuses is `unknown` (no TLS reply), never refused; what it accepts is certain. A server with `tls-auth` or `tls-crypt` can only be probed with its client profile ([docs/openvpn.md](docs/openvpn.md)).
- IKE probes stop at IKE_SA_INIT: they show which key exchange the responder **selects** (evidence `sa_selected`), not a completed ML-KEM exchange, and nothing about IKE_AUTH ([docs/ike.md](docs/ike.md)).
- Nothing here validates the *strength* of an implementation, only the negotiated algorithms.
- Not a cryptographic inventory: no DTLS probe and only a first-flight QUIC probe (both run their own TLS 1.3 handshakes), no firmware or hardware roots of trust, no crypto inside applications, containers or binaries, no Certificate Transparency.
- TLS 1.2 has no standardized hybrid key exchange (RFC 10024 defines the hybrids for TLS 1.3), so a server whose highest version is TLS 1.2 or older is classical whatever its cipher suites (shown by a completed TLS 1.2 handshake or a ServerHello naming the older version).
- The ClientHello checks pad one classical hello (`TLS-LARGE-CH`) and split it across 512-byte TLS records (`TLS-SPLIT-CH`); where TCP segments break is left to the operating system.
- `known_hosts` matching follows ssh's rules and default files but does not check host certificates (`@cert-authority`). A host's IP is looked up only when the target names one (`--all-ips`, Nmap input): ssh's `CheckHostIP` is off by default, and pqprobe does not apply it.

## Roadmap

- QUIC: complete the handshake (Handshake keys, verified Finished) instead of stopping at the ServerHello; a DTLS 1.3 hybrid key-exchange probe
- Merkle Tree Certificate detection once servers deploy them (Let's Encrypt's stated goal is general availability in early February 2027, per its 2026-12-03 post; a goal, not a commitment)
- Subdomain discovery (CT logs)
- Headscale and Tailscale PQ verification against live nodes
- Checking `mlkem1024nistp384-sha384` against a real server (the OpenSSH builds tested here lack it)

## Related tools and credit

- [pqcscan](https://www.helpnetsecurity.com/2025/07/14/pqcscan-open-source-post-quantum-cryptography-scanner/) (Anvil Secure; linked through Help Net Security's write-up): scans SSH and TLS servers for advertised PQC algorithms.
- [KEMtrail](https://github.com/Nextron-Labs/KEMtrail) (Nextron Labs, Rust, Apache-2.0): active handshake probes for TLS, SMTP/IMAP/POP3 STARTTLS and SSH, with text, HTML, JSON, JSONL and CSV output, Nmap import and a `--require` gate. Its `thorough` profile also covers `MLKEM512` and `X25519Kyber768Draft00`.

KEMtrail's documentation gave pqprobe these design ideas: the controlled-negative rule, evidence strength per result, the static-RSA TLS 1.2 probe, a stable-ID catalog with per-stack fixes (`pqprobe explain`), and the exit-code convention (1 error, 2 policy failure, 3 could not confirm). **No code was copied.** The probes that need hand-built ClientHellos (HelloRetryRequest, ML-DSA, pure ML-KEM, the two probe-only groups, large ClientHello) are implemented in pqprobe's own raw engine and checked against OpenSSL 4.1.0, an implementation neither tool wrote (the Kyber draft: two live Cloudflare hosts, since OpenSSL does not implement it). Two independent scanners are a useful cross-check: where they disagree, a packet capture decides.
pqprobe also covers WireGuard (PSK and Rosenpass rotation) and the local machine, which KEMtrail's documentation does not list, and it has the `--score` rating.

## Development

```
go vet ./... && go test -race ./...
```

Oracle tests against OpenSSL and OpenSSH, the fuzz targets and how releases are built: [docs/development.md](docs/development.md).

## License

MIT, see [LICENSE](LICENSE).
