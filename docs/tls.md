[README](../README.md) · [Documentation](../README.md#documentation)

# TLS

## What a scan does

Each probe is its own short connection, so results are isolated and one slow answer does not hide another. The ClientHellos are built by hand (`internal/rawtls`, Go standard library only: `crypto/mlkem`, `crypto/ecdh`, ...) because Go's `crypto/tls` cannot send a pure ML-KEM group, a HelloRetryRequest-only client, an ML-DSA-only client, a padded ClientHello or an SSL 3.0 hello. Where a probe reports `completed_handshake`, the engine has completed the TLS 1.3 key schedule and verified the server's Finished message, so both sides derived the same secret. The other probes stop at the ServerHello, the HelloRetryRequest or an alert and report weaker evidence (see below). The engine offers the TLS 1.3 suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`, so a server that allows only ChaCha20-Poly1305 still completes; ChaCha20-Poly1305 is implemented in the package (the standard library does not export it) and is checked against the RFC 8439 vector, `golang.org/x/crypto` and OpenSSL 4.1.0.

| Profile | Probes |
|---|---|
| `quick` | Phase 1 only: classical control handshake, a default-client handshake (what most clients get), TLS 1.2. A dedicated `X25519MLKEM768` probe runs only if the default client did not get it. The report says so in a note |
| `standard` (default) | Phase 1, then each hybrid group alone, static-RSA TLS 1.2, pure `MLKEM768`, TLS 1.0 and 1.1; then, when a hybrid group was accepted, group preference (hello sent in both orders) and the HelloRetryRequest upgrade. The large-ClientHello check runs here only when a hybrid probe got no answer while a small classical hello was answered |
| `thorough` | Standard, plus pure `MLKEM1024` and `MLKEM512`, the obsolete `X25519Kyber768Draft00`, an ML-DSA-only authentication probe, a certificate-compression probe (RFC 8879), SSL 3.0, a HelloRetryRequest-forced client and the large-ClientHello check |

Defaults: 4 targets at once, 8 connections at once per target (2 for STARTTLS), 8 s per connection attempt, dial, STARTTLS dialogue and handshake included (15 s for STARTTLS), one retry. A retry happens only after a timeout, reset or early close; an alert or a refusal is never retried.

## Groups

| Group | Codepoint | Client share | Server share |
|---|---|---|---|
| `X25519MLKEM768` | 0x11ec | 1216 | 1120 |
| `SecP256r1MLKEM768` | 0x11eb | 1249 | 1153 |
| `SecP384r1MLKEM1024` | 0x11ed | 1665 | 1665 |
| `MLKEM768` (pure) | 0x0201 | 1184 | 1088 |
| `MLKEM1024` (pure) | 0x0202 | 1568 | 1568 |
| `MLKEM512` (pure, probe-only) | 0x0200 | 800 | 768 |
| `X25519Kyber768Draft00` (obsolete, probe-only) | 0x6399 | 1216 | 1120 |

The three hybrids are the groups of RFC 10024; the sizes were checked against it, against live servers and against OpenSSL 4.1.0. The pure groups use the encapsulation-key and ciphertext sizes of FIPS 203.

Four more registered hybrids are known by name but never offered: `SecP256r1MLKEM512` (0x11e9), `MLKEM512X25519` (0x11ea), `curveSM2MLKEM768` (0x11ee) and `MLKEM1024X448` (0x11ef), all individual drafts in the IANA registry. pqprobe has no key share for them; the names only make a report readable when a server mentions one.

**Probe-only groups.** The Go standard library has no ML-KEM-512 and no Kyber round-3 implementation, so there is no key pair to make for `MLKEM512` and `X25519Kyber768Draft00`. pqprobe sends a structurally valid key share with no private key behind it (an encapsulation key that passes the FIPS 203 input checks; for the draft, a real X25519 share followed by such a key) and stops at the ServerHello. The evidence is `server_key_share`: the server selected the group and answered with a share of the right size. The server's Finished is not verified, so this is weaker than `completed_handshake`.

- `MLKEM512` accepted counts as PQ key exchange (posture `pq`). A server that offers **only** `MLKEM512` never completes a handshake with pqprobe, so its other group results and its mode stay `unknown`. Checked against OpenSSL 4.1.0 (`s_server -groups MLKEM512`).
- `TLS-KEX-KYBER-DRAFT` is informational and never changes the posture or the mode. The share layout (X25519 first, then the Kyber768 public key) follows `draft-tls-westerbaan-xyber768d00`. On 2026-12-04 `cloudflare.com` and `pq.cloudflareresearch.com` selected the group and answered with a 1120-byte share; no handshake was completed with it.

## Mode and fallback

`TLS-MODE` summarizes how the server treats clients with and without PQ support: `hybrid-preferred`, `hybrid-required`, `pure-pq-required`, `classical-preferred` (a PQ group works but a default client gets a classical one), `classical-only`, `unknown`. The fallback is `classical-accepted`, `classical-refused` or `unknown`. A refusal is concluded from an alert only after a client offering X25519, P-256, P-384 and P-521 was refused too (a server that merely lacks X25519 refuses an X25519-only client as well).

## Inconclusive is not negative

- **Controlled negative:** a TLS alert counts against a group only if some handshake of the same kind completed on that server in this run. If none did, the alert could be about the probe (SNI, ALPN, a middlebox) and the group is `unknown`. A server that holds only an ML-DSA certificate refuses every hello without ML-DSA: its group results are `unknown`, not failures (tested against OpenSSL 4.1.0 with an ML-DSA-65 certificate). A probe-only selection (`MLKEM512`, the Kyber draft) does not count as a completed handshake here.
- **Control endpoint:** known hybrid-capable endpoints detect a local middlebox that breaks hybrid TLS. They are tried in order (default `cloudflare.com`, then `www.google.com`, two operators, so one being blocked does not void the check; `--control-host` names others; `--no-control` skips it) until one completes an `X25519MLKEM768` handshake, and every TLS report gets a note naming the endpoint that passed and any that failed. A control cannot rule out a middlebox that treats only some destinations differently. If every endpoint fails, pqprobe demotes to `unknown`: failed `TLS-KEX-*` groups, a failed `TLS-STARTTLS`, warnings from the forced-HelloRetryRequest and large-ClientHello probes, the "not accepted" passes for TLS 1.0, TLS 1.1 and SSL 3.0, a `TLS-12-RSA-KEX` pass that rested on an alert, a `classical` posture, and a mode or fallback that rested on a refusal (a `TLS-REQUIRE` result that was not already `unknown` goes with it). The report carries a note saying the control failed.
- A server shown to top out below TLS 1.3 is classical: a TLS 1.2 handshake completed and no TLS 1.3 one did, or a ServerHello named an older version (TLS 1.0, 1.1, SSL 3.0) in answer to a newer hello. Hybrid groups then fail with that evidence, and `TLS-12-RSA-KEX` says TLS 1.2 is not accepted at all.
- Timeouts, resets and unreachable hosts are always `unknown`.
- Every result carries an `evidence` field (JSON, CSV, HTML; `-v` in text), strongest first: `completed_handshake`, `server_key_share`, `hello_retry_request`, `advertised`; and `controlled_comparison`, `server_hello`, `server_alert`, `derived`, `observed_state`, `configured`, `server_reply`. `server_key_share` is what the probe-only groups report, and what an SSH exchange reports when the host key is of a type pqprobe does not verify. The text report prints the evidence on every `pass` that rests on `server_key_share`, `hello_retry_request` or `advertised` even without `-v`, so an observed pass never reads like a proven one. A `fail` rests on `server_alert`, a completed handshake or a controlled comparison, never on a timeout.
- `completed_handshake` means the server's Finished verified in that run: both sides derived the same secret. The raw engine also checks the server's CertificateVerify signature with the leaf certificate's key (ECDSA, Ed25519, RSA-PSS always; and ML-DSA with Go's `crypto/mldsa`); `TLS-MLDSA` says whether its signature verified, was not checked, or failed (a warning). None of this tests the server's implementation for flaws beyond that.
- **Mutual TLS.** When any handshake met a CertificateRequest, the report carries a note. pqprobe presents no client certificate. TLS 1.3 results stand, because the server sends its Finished before it checks the client and pqprobe has verified it by then; a TLS 1.2 handshake that the server aborts may have failed for the missing certificate rather than for its key exchange.

## STARTTLS

`--starttls smtp|imap|pop3|ftp|postgres` (or a `host:port:smtp` target, a URL such as `smtp://mail.example.com`, or the usual port) runs the protocol's upgrade dialogue on every probe connection and then the normal probes: SMTP and IMAP STARTTLS, POP3 `STLS`, FTP `AUTH TLS`, the PostgreSQL `SSLRequest`. Names such as `imaps`, `pop3s`, `smtps`, `ftps` and `ldaps` mean TLS from the first byte.

- The dialogue stops at the upgrade. No login, mail or query is sent.
- STARTTLS is opportunistic: anyone on the path can strip it, and a client that does not insist on TLS then continues in plaintext. A PQ key exchange only matters once the client refuses to continue without TLS (MTA-STS or DANE between mail servers, a require-TLS setting in clients).
- `TLS-STARTTLS` is `fail` only when the server's **own reply** shows that it does not offer the upgrade. The posture is then `classical`, the mode `classical-only`, and only the three phase-1 connections are made. "Not offered" means:
  - SMTP: the EHLO reply lists no STARTTLS, or EHLO is answered 500, 502 or 504;
  - IMAP: the CAPABILITY list has no STARTTLS;
  - POP3: the CAPA list has no STLS, or both CAPA and STLS are answered `-ERR`;
  - FTP: `AUTH TLS` is answered 500, 502, 504, 530 or 534;
  - PostgreSQL: the SSLRequest is answered `N` or with an error message.
- Everything else is `unknown`: a timeout, a reset, a reply that was not understood, an SMTP EHLO that was refused for another reason, or an upgrade that the server advertised and then refused.
- `--helo NAME` sets the SMTP EHLO name; raise `--timeout` for a slow greeter.
- Tested: the upgrade was checked against real servers for SMTP (`smtp.gmail.com:587`), IMAP (`imap.gmx.net:143`), POP3 (`pop.gmx.net:110`) and FTP (`test.rebex.net:21`), and the "server offers no upgrade" path against FTP (`ftp.gnu.org:21`, `AUTH TLS` answered 530) and PostgreSQL (`hh-pgsql-public.ebi.ac.uk:5432`, SSLRequest answered `N`). A PostgreSQL server that accepts the SSLRequest was tested only against local fake servers.

## Certificates

- `TLS-CERT-CHAIN` rates the **weakest non-root certificate** the server sends. Tiers: `post-quantum` (ML-DSA, SLH-DSA), `interim` (P-384, P-521, RSA 3072+), `rsa-2048`, `non-cnsa-ecc` (P-256, Ed25519, Ed448), `weak` (RSA under 2048 bits, SHA-1 or MD5 signature, DSA) and `unknown` (an algorithm pqprobe does not recognise). Results: `post-quantum` is `pass`; `interim`, `rsa-2048` and `non-cnsa-ecc` are `info` (`rsa-2048` and `non-cnsa-ecc` carry a fix, so `--policy cnsa` turns them into warnings); `weak` is `fail` (this includes ECDSA P-224); `unknown` is `unknown`. `TLS-CERT` likewise carries a fix for an RSA leaf under 3072 bits. A root in the chain is ignored: clients take trust anchors from their own store.
- The detail lists every certificate's **key** and the **signature algorithm** its issuer used (`leaf ECDSA-P-256 (signed ECDSA-SHA384), intermediate ECDSA-P-384 (signed SHA384-RSA)`). The signature on the topmost certificate shows the family of the root's key, which is not sent. When every rated key is post-quantum but a certificate still carries a classical signature from an unrated issuer (post-quantum certificates under a classical root), the result is `info`, not `pass`, the report's auth is `classical`, and `--score` gives the chain 24 points instead of 28: the path still rests on a classical signature. Checked with OpenSSL 4.1.0 certificates (an ML-DSA-65 leaf under an RSA-3072 root and under an ML-DSA-44 root).
- Trust is checked with Go's verifier against **this machine's** system roots. The detail says "the chain verifies against this machine's system roots" or "does NOT verify ... (error)", plus a note when the server did not send the leaf's issuer (an incomplete chain, which browsers often repair by fetching the issuer and pqprobe does not). A failure can mean a private CA, an incomplete chain or a root this machine lacks; a private CA installed in the system store counts as trusted. `crypto/x509` verifies ML-DSA chains too, so a post-quantum chain is trust-checked like any other (tested with an OpenSSL 4.1.0 ML-DSA-44 root and ML-DSA-65 leaf). Where verification cannot run (SLH-DSA or Ed448, or no system roots) the detail says nothing about trust, and `--score` marks the chain "trust not verified".
- `--ca-cert FILE` (tls, scan) **adds** the PEM certificates in FILE to the system roots, for an internal CA; a scan that mixes internal and public targets still verifies both. The detail then says "system roots plus the --ca-cert bundle". A chain that verifies only through the bundle is treated as a private CA by `TLS-CERT-LIFETIME`.
- **Name check.** When the target is a DNS name or `--sni` is set, the detail also says whether the leaf covers that name ("the leaf covers NAME" or "does NOT cover NAME (error)"). It is reported apart from trust and does not change the status, the score or the policy result. A bare IP target without `--sni` is not name-checked: few certificates list IP addresses.
- `TLS-CERT-LIFETIME` compares the leaf's validity with the CA/Browser Forum limit: 398 days before 2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15, 47 days from 2029-03-15. At 100 days or less it passes. Above that it is `info` while the lifetime is within the limit that applied when the certificate was issued. Over that limit it is a `warn` when the chain verifies against this machine's system roots alone and `info` otherwise: pqprobe cannot tell a private CA (not bound by the limit) from an incomplete chain or a missing root, so it does not apply the public limit. An expired chain fails.
- `TLS-CHAIN-P256-CA`: Google's Chrome security blog (2026-12-03) says Chrome intends to stop trusting CA keys that use ECDSA P-256 from 2027-03-15 and that full PQ web authentication will need Merkle Tree Certificates. The check flags P-256 keys on CA certificates **the server sends**. The post does not say whether roots, intermediates or both are meant, and roots are normally not sent, so a clean result is `info`, never `pass`. This is a browser trust-policy check: it says nothing about P-256 being broken, and a chain that passes it is still not post-quantum authentication.
- `TLS-CERT-COMPRESSION` (thorough): offers RFC 8879 certificate compression (brotli, zstd, zlib) and reports whether the server compressed its Certificate message. `pass` when it did, `info` when it sent it uncompressed (with a fix) or refused the extension; advisory, never changes the posture. ML-DSA chains are several times larger than ECDSA ones, so compression saves round trips. A zlib chain is inflated (bounded by the declared length) and its CertificateVerify checked; for brotli and zstd only the algorithm is recorded, because the standard library has neither decoder. Checked on 2026-12-09: `cloudflare.com` compresses with brotli, `www.facebook.com` with zstd (and zlib when only zlib is offered), `www.google.com` not at all; the Finished verified over the compressed message in each case.
- Signatures are not attackable retroactively: the certificate checks are about migration lead time, not harvest-now-decrypt-later.

## `--score`

Adds a 100-point rating to TLS reports (text, JSON and HTML). The rubric is the one published for [rauchg/ismywebsitepostquantum](https://github.com/rauchg/ismywebsitepostquantum), written out again here (not that site's code): key exchange 45, protocol 15 (TLS 1.3 and no TLS 1.0/1.1), weakest non-root certificate 28, leaf lifetime 12. Grades: A+ from 97, A 88, A- 82, B+ 75, B 65, C 50, D 35, otherwise F. Every point is listed per line. The score rates a configuration; it never changes a posture or an exit code.
It mixes three things: the key-exchange line is the harvest-now-decrypt-later part, the protocol line is hygiene, and the two certificate lines are authentication and migration lead time. That is why `cloudflare.com` in the README example has a `pq` posture and a 68: its key exchange is post-quantum, its chain is P-256 and TLS 1.0/1.1 are still accepted. Read the posture for confidentiality and `auth` for authentication; the score is kept as published so it stays comparable with that site.

## `--require hybrid|pq-only`

A gate for pipelines, TLS targets only. `hybrid` passes on hybrid-preferred and hybrid-required and fails on the classical modes and on pure-pq-required. `pq-only` passes on hybrid-required and pure-pq-required and fails on hybrid-preferred and the classical modes. A mode that could not be determined is `unknown`.
A failed requirement exits **2** at once. An undetermined one exits **3** whatever `--fail-on` says.
