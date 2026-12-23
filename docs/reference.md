[README](../README.md) · [Documentation](../README.md#documentation)

# Reference

## Minimum versions that matter

| Component | PQ key exchange by default |
|---|---|
| OpenSSH | `sntrup761x25519-sha512` since 9.0, `mlkem768x25519-sha256` added in 9.9 and default since 10.0; 10.1 and later warn at connect time when the exchange is not PQ ([openssh.com/pq.html](https://www.openssh.com/pq.html)) |
| OpenSSH PQ signature | `ssh-mldsa44-ed25519`: experimental under an `@openssh.com` name from 10.4 (off by default; `ssh -Q key` of the 10.5p1 tested here lists only that name), the plain name enabled in 10.6; keys made with the experimental name must be regenerated ([10.4 release notes](https://openssh.org/txt/release-10.4), [oss-security post](https://openwall.com/lists/oss-security/2026/10/06/2)) |
| OpenSSL | 3.5+ (`X25519MLKEM768`) |
| LibreSSL | 4.3.x adds an `X25519MLKEM768` TLS key share (first stable release 4.3.2) and 4.4 makes libtls prefer it, per its [release notes](https://www.libressl.org/releases.html) (not tested here); the macOS system `openssl` is LibreSSL 3.3.6 |
| Go | 1.24+ (`crypto/tls`) |
| Java | JDK 27 puts `X25519MLKEM768` first in the default groups and does not enable the two NIST-curve hybrids by default ([JEP 527](https://openjdk.org/jeps/527); not tested here) |
| OpenVPN 2.x | any version linked against OpenSSL 3.5+ (`X25519MLKEM768` in the control channel unless `tls-groups` overrides it); 2.7 logs the negotiated group |
| strongSwan | 6.0+ (`ke1_mlkem768`: ML-KEM as an RFC 9370 additional key exchange, with the `ml` plugin or OpenSSL 3.5+) |
| Tailscale | 1.106.3+ (peers must also be new); the status label needs 1.106.4+, and 1.106.6+ keeps it after a session ends (`LastProtocol`) |

## Glossary

- **HNDL (harvest now, decrypt later):** traffic recorded today can be decrypted once a quantum computer exists. This is why key exchange is migrated first.
- **Shor's algorithm:** breaks RSA, DH and elliptic-curve crypto on a large enough quantum computer. The main threat.
- **Grover's algorithm:** only halves symmetric key strength (AES-128 -> ~64-bit effective); use 256-bit keys.
- **ML-KEM (FIPS 203):** NIST key-encapsulation standard; replaces RSA key transport and (E)CDH key exchange.
- **ML-DSA (FIPS 204):** NIST lattice signature standard. **SLH-DSA (FIPS 205):** hash-based signatures, the conservative option.
- **Hybrid:** classical and PQ algorithms combined (`X25519MLKEM768`), so security holds if either one holds.
- **Crypto-agility:** being able to swap algorithms without disrupting operations; the NCSC argues organisations should plan for it as part of migration.

## Sources

- [NSA: Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (read as search excerpts only, see [nsa-advisory.md](nsa-advisory.md))
- [NSA press release, 2026-12-02](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [Joint statement from ONCD, NSA and CISA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [Cloud Security Alliance research note on the NSA advisory](https://labs.cloudsecurityalliance.org/research/csa-research-note-nsa-immediate-pqc-directive-private-disclo/) (describes the advisory's inventory wording and reports the Valsorda reading)
- [RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/html/rfc10024) and [RFC 10042: Post-Quantum/Traditional Hybrid Key Exchange with the Module-Lattice-Based Key-Encapsulation Mechanism for Use in SSH](https://www.rfc-editor.org/rfc/rfc10042)
- [OpenSSH: post-quantum cryptography](https://www.openssh.com/pq.html), [OpenSSH 10.4 release notes](https://openssh.org/txt/release-10.4) and [oss-security post of 2026-10-06](https://openwall.com/lists/oss-security/2026/10/06/2)
- [RFC 9941: Secure Shell (SSH) Key Exchange Method Using Hybrid Streamlined NTRU Prime sntrup761 and X25519 with SHA-512](https://www.rfc-editor.org/rfc/rfc9941)
- [Chrome: keeping HTTPS connections safe](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (P-256 CA keys, MTC)
- [Apple Root Program Policy](https://github.com/apple/apple-root-program/blob/main/policy.md) (version 2.1 of 2026-12-10, section 1.7.1: ECDSA P-256 CA keys)
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) (October 2026: classical key establishment and signatures deprecated after 2030, disallowed after 2035; 112-bit symmetric and SHA-1 in validated modules disallowed after 2030)
- [Microsoft Edge: post-quantum certificate changes (2026-12-04)](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) (Edge stops trusting chains with a P-256 CA key by 2027-03-15; Windows removes P-256 roots on 2027-02-23)
- [CVE-2026-2673](https://www.rapid7.com/db/vulnerabilities/cve-2026-2673/) (OpenSSL 3.5/3.6 skip the HelloRetryRequest when a DEFAULT group list is edited; fixed in 3.5.6 and 3.6.2)
- [draft-ietf-ipsecme-ikev2-mlkem](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem) (ML-KEM in IKEv2, method IDs 35 to 37), RFC 9370 (multiple key exchanges in IKEv2), RFC 9242 (IKE_INTERMEDIATE), RFC 8784 (PPK), RFC 7383 (IKEv2 fragmentation)
- [OpenVPN Access Server: post-quantum cryptography](https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/) (`tls-groups`, `key agreement:` log line) and [OpenVPN: PQC readiness guide (2026-12-10)](https://blog.openvpn.net/pqc-readiness-guide)
- [ismywebsitepostquantum scoring source](https://github.com/rauchg/ismywebsitepostquantum/blob/main/src/lib/scoring.ts) (the `--score` rubric)
- [MS-RDPBCGR: Remote Desktop Protocol, Basic Connectivity and Graphics Remoting](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/5073f4ed-1e93-45e1-b039-6e30c385867c) (the X.224 negotiation before TLS) and [Microsoft: Remote Desktop Protocol and PQC TLS 1.3 Hybrid](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/remote-desktop-protocol-and-pqc-tls-1-3-hybrid/4562178)
- [CycloneDX 1.7 JSON reference](https://cyclonedx.org/docs/1.7/json/) and [1.6](https://cyclonedx.org/docs/1.6/json/) (`--format cbom`), [CycloneDX specification](https://github.com/CycloneDX/specification) (schemas, `cryptography-defs.schema.json`) and [cyclonedx-gomod](https://github.com/CycloneDX/cyclonedx-gomod) (the release SBOMs)
- [NCSC: cryptographic agility as part of your PQC migration](https://www.ncsc.gov.uk/blogs/cryptographic-agility-part-of-your-pqc-migration)
- [Cloudflare PQC support matrix](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)
- [Tailscale changelog](https://tailscale.com/changelog) (1.106.3, 1.106.4 and 1.106.6), [Tailscale: post-quantum key exchange](https://tailscale.com/blog/pqc-key-exchange) and the [ipn/ipnstate source](https://github.com/tailscale/tailscale/blob/main/ipn/ipnstate/ipnstate.go) (`Protocol`, `LastProtocol`)
- [Rosenpass](https://rosenpass.eu), [NetBird PR #1153](https://github.com/netbirdio/netbird/pull/1153), [NetBird: post-quantum key exchange](https://docs.netbird.io/client/post-quantum-key-exchange) and the [client/status source](https://github.com/netbirdio/netbird/blob/main/client/status/status.go) (`mlkemEnabled`, `mlkemStrict`, `quantumResistance`)
- [Let's Encrypt: crypto algorithms (2026-12-03)](https://letsencrypt.org/2026/12/03/crypto-algorithms)
- [LibreSSL release notes](https://www.libressl.org/releases.html) and [JEP 527](https://openjdk.org/jeps/527)
