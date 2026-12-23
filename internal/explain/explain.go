// Package explain holds one short entry per result ID: what the check means
// and what to change. The catalog idea (stable IDs plus per-stack guidance) is
// borrowed from KEMtrail (Nextron-Labs, Apache-2.0); the text is original.
package explain

import (
	"fmt"
	"sort"
	"strings"
)

// Entry describes one check ID.
type Entry struct {
	ID    string
	Why   string
	Fix   string
	Notes string // limits and caveats, including anything unverified
}

const nginxFix = `nginx (must be linked against OpenSSL >= 3.5):
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
Go server (hybrid is the default since Go 1.24; to pin it):
    tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
OpenSSL 3.5+ library default already offers X25519MLKEM768 first; to set it
explicitly use the group list "X25519MLKEM768:X25519:prime256v1".
After the change re-run: pqprobe tls <host>`

// nsaSource states what the NSA-list checks rest on, and how much of it was read.
// nistSource is the NIST transition timeline cited where a finding is about
// a quantum-vulnerable algorithm.
const nistSource = "NIST IR 8547 (Transition to Post-Quantum Cryptography Standards, October 2026) deprecates quantum-vulnerable key establishment " +
	"and signatures (RSA, ECDSA, EdDSA, finite-field and elliptic-curve Diffie-Hellman) after 2030 and disallows them after 2035; " +
	"high-impact federal systems follow OMB's earlier dates of 2030-12-31 for key establishment and 2031-12-31 for signatures. " +
	"It accepts hybrid key establishment through SP 800-56C (either secret first) and treats AES and SHA-2 as safe."

const nsaSource = "Source: the NSA advisory 'Immediate Actions to Push Toward Post-Quantum' (NSA press release of 2026-12-02), listed in the PDF excerpts as PP-26-4956, version 1.0, December 2026; neither the press release nor the Cloud Security Alliance research note gives that identifier. " +
	"The PDF could not be retrieved when this was written (a site error, then unreadable bytes), so only search-engine excerpts of it were read; the rest of the document was not. " +
	"The excerpts show an inventory action that asks operators to record the algorithms used for key establishment, signatures and certificates and to check for any not approved in CNSA 2.0 or 1.0, with elliptic curves other than P-384 or P-521 and EdDSA among the examples, " +
	"and a TLS 1.3 action that mentions ML-KEM-1024 and says to leave no non-PQC defaults in place. The advisory is addressed to owners, operators and vendors of National Security Systems. Neither the excerpts nor the press release give a technical basis for the list."

const sshFix = `sshd_config (OpenSSH 9.0+ has sntrup761x25519, 10.0+ has mlkem768x25519):
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Check what your build supports first: ssh -Q kex
Reload sshd, then re-run: pqprobe ssh <host>`

var catalog = []Entry{
	{ID: "TLS-13", Why: "Hybrid key exchange exists only in TLS 1.3. A server that tops out at TLS 1.2 (or older) cannot give any client a PQ key exchange. pqprobe concludes this from a completed TLS 1.2 handshake, or from a ServerHello that names an older version (TLS 1.0, 1.1, SSL 3.0) in answer to a newer hello; a timeout or reset never counts.",
		Fix: "Enable TLS 1.3 (nginx: ssl_protocols TLSv1.2 TLSv1.3; Go: default; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3)."},
	{ID: "TLS-KEX-X25519MLKEM768", Why: "X25519MLKEM768 is the hybrid group browsers, Go >= 1.24 and OpenSSL >= 3.5 offer by default. Recorded traffic that used it stays confidential if either X25519 or ML-KEM-768 holds.",
		Fix: nginxFix, Notes: "Probed with a ClientHello that offers only this group. A rejection counts only when the server answered with an explicit TLS alert; timeouts and resets are reported as unknown."},
	{ID: "TLS-KEX-SECP256R1MLKEM768", Why: "Optional hybrid (P-256 + ML-KEM-768). Rejection is informational: clients overwhelmingly use X25519MLKEM768.",
		Fix: "Only if you have clients that require it; same server options as X25519MLKEM768."},
	{ID: "TLS-KEX-SECP384R1MLKEM1024", Why: "Optional hybrid (P-384 + ML-KEM-1024), the combination whose parts both stay inside the NSA 2026-12-02 inventory guidance. Few stacks implement it yet.",
		Fix: "Enable it where your TLS library supports it, after X25519MLKEM768 so browsers keep working.", Notes: "Rejection is informational by default and a warning only under --policy cnsa."},
	{ID: "TLS-KEX-NEGOTIATED", Why: "What a default Go client (hybrid first, X25519 second) actually ends up with. 'Accepted' in isolation does not mean 'preferred': a server that ranks classical groups first hands most clients classical key exchange.",
		Fix:   "Put X25519MLKEM768 before X25519 in the server's group preference. " + nginxFix,
		Notes: "A Go client sends one key share, so server-side preference between two shares cannot be simulated; this check shows what that client gets."},
	{ID: "TLS-NSA-LIST", Why: "Advisory check. The NSA advisory of 2026-12-02 tells operators to inventory curves other than P-384/P-521. Passes when SecP384r1MLKEM1024 is accepted, otherwise informational.",
		Fix: "Enable SecP384r1MLKEM1024 where available.", Notes: nsaSource + " Advisory results never change the posture unless --policy cnsa is set."},
	{ID: "TLS-CERT", Why: "Certificate key inventory. 256-bit-curve and EdDSA keys are listed in the same advisory; TLS signatures are not attackable retroactively, so this is about migration lead time, not harvest-now-decrypt-later. " + nistSource,
		Fix: "Request an ECDSA P-384 (or RSA 3072+) certificate. With ACME the key type of the CSR decides."},
	{ID: "TLS-CHAIN-P256-CA", Why: "Two root programs are moving off ECDSA P-256 CA keys. Apple Root Program Policy v2.1 (section 1.7.1, 2026-12-10): no new subordinate CA certificate with a P-256 key from 2026-12-10, no subscriber certificate signed by a P-256 key from 2027-01-15, and on 2027-03-15 Apple blocks every CA certificate in its program that has a P-256 key. Chrome's security blog (2026-12-03) announced the intent to stop trusting P-256 CA keys on the same 2027-03-15. " +
		"Microsoft (2026-12-04): Edge and WebView2 plan to stop trusting any site certificate that chains to a P-256 CA key, root or intermediate, by 2027-03-15, " +
		"and Windows removes trust in P-256 root certificates on 2027-02-23. Every CA key in the chain counts, the root included.",
		Fix: "Get a certificate from a chain without ECDSA P-256 CA keys, the root included (P-384 or RSA 3072+), and re-issue well before 2027-02-23 if the root is P-256 and Windows clients matter, otherwise before 2027-03-15.",
		Notes: "Warn when a CA certificate in the chain has a P-256 key. Roots are normally not served, so pqprobe also builds the chain against the trust store " +
			"(the system roots plus --ca-cert) and checks the root it ends at; a chain that does not verify, or verifies to different roots, leaves the root unchecked, and a clean result is info, never pass. " +
			"The detail adds an Apple policy violation when a served P-256 subordinate CA was signed on or after 2026-12-10, or when the leaf was signed by a P-256 issuer on or after 2027-01-15 (the NotBefore stands in for the signing date). " +
			"Apple's and Windows' dates are published policy; Chrome's and Edge's are announced plans. Advisory: it never changes the posture."},
	{ID: "TLS-3DES", Why: "3DES (TDEA) gives 112-bit security with a 64-bit block, which Sweet32 exploits on long sessions. NIST IR 8547 disallows 112-bit symmetric algorithms after 2030. It concerns legacy TLS 1.0 to 1.2 clients, not the post-quantum key exchange.",
		Fix:   "Remove the 3DES suites (OpenSSL: add !3DES to the cipher string; nginx: ssl_ciphers without DES-CBC3; Windows: disable TLS_RSA_WITH_3DES_EDE_CBC_SHA).",
		Notes: "Standard profile. One TLS 1.0 to 1.2 handshake that offers only TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA and TLS_RSA_WITH_3DES_EDE_CBC_SHA. Pass needs an explicit refusal; silence is unknown. A server that selects 3DES and then asks for a client certificate counts as accepting it. Advisory: it never changes the posture."},
	{ID: "TLS-12-ACCEPTED", Why: "TLS 1.2 has no standardized PQ key exchange, so legacy clients that only speak it get classical key exchange. TLS 1.3 clients are protected from being downgraded to it.",
		Fix: "Drop TLS 1.2 only when you know no client needs it; otherwise leave it and make sure TLS-12-RSA-KEX passes."},
	{ID: "TLS-12-RSA-KEX", Why: "Static RSA key exchange encrypts the session key to the server's long-term RSA key. Anyone who records the traffic and later recovers that key (or breaks RSA) decrypts every session, with no PQ protection at all.",
		Fix:   "Remove TLS_RSA_* suites. nginx/OpenSSL: ssl_ciphers 'ECDHE+AESGCM:ECDHE+CHACHA20'; Go: tls.Config.CipherSuites with ECDHE suites only (Go 1.22+ no longer enables RSA key exchange by default).",
		Notes: "Probed with Go's TLS_RSA_* suites. A timeout is reported as unknown, never as absent."},
	{ID: "TLS-MODE", Why: "How the server treats clients with and without PQ support. hybrid-preferred: a hybrid group is accepted, a default client gets it, classical clients are still served. hybrid-required: a hybrid group is accepted and clients that offer only classical groups are refused. pure-pq-required: only pure ML-KEM groups work and classical-only clients are refused. classical-preferred: a PQ group works but a default client is given a classical one. classical-only: no PQ group is accepted. unknown: the probes were inconclusive. " + nistSource,
		Fix:   "Informational. hybrid-preferred is the usual target today; hybrid-required fits closed environments where every client is known to offer a hybrid group; for classical-preferred fix the group preference (TLS-GROUP-PREF).",
		Notes: "The fallback behind hybrid-required and pure-pq-required is concluded from an alert, and only after a client that offers X25519, P-256, P-384 and P-521 is refused too (an X25519-only client is also refused by a server that merely lacks X25519). A refusal can be produced by a TLS-intercepting network, so a failing control endpoint resets these modes to unknown."},
	{ID: "TLS-P384", Why: "Where a client lands when no hybrid group is in play. The NSA advisory of 2026-12-02 keeps P-384 and P-521 among the curves; Firefox Nightly and Go 1.27.5 now list secp384r1 first with a secp384r1 share, while Chrome keeps x25519 first. The check tries secp384r1 alone (TLS 1.3, handshake verified, and TLS 1.2) and the two classical clients, and names the group each gets.",
		Fix:   "Enable secp384r1 after the hybrid groups (OpenSSL: Groups = X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1); rank it above x25519 if you follow the advisory.",
		Notes: "Standard and thorough profiles. Info, never a warning, by default: a Fix appears when secp384r1 is refused or a client that prefers it is moved to another curve, and --policy cnsa turns that into a warning. The classical hellos stop at the ServerHello (or HelloRetryRequest); the secp384r1-only one verifies the server Finished."},
	{ID: "TLS-REQUIRE", Why: "Gate for pipelines: pqprobe exits 2 when the server's mode does not satisfy --require and 3 when the mode could not be determined. hybrid: a hybrid group is accepted and a default client uses it (hybrid-preferred or hybrid-required). pq-only: post-quantum key exchange with no classical fallback (hybrid-required or pure-pq-required). cnsa2: CNSA 2.0, transitional: TLS 1.3, SecP384r1MLKEM1024 or MLKEM1024 accepted, and every served certificate (a served root aside) on ML-DSA-87, or on P-384, P-521 or RSA-3072+ keys while public CAs cannot issue ML-DSA-87; with --require cnsa2 the ML-KEM-1024 probes run in every profile.",
		Fix:   "Change the server's group configuration until the mode matches, or relax the requirement. pq-only locks out every client without PQ support: check the client population first.",
		Notes: "Applies to TLS targets only. An undetermined mode is reported as unknown, never as a pass."},
	{ID: "TLS-STARTTLS", Why: "Mail, FTP, PostgreSQL and RDP servers start in plaintext and move to TLS in-band (SMTP and IMAP STARTTLS, POP3 STLS, FTP AUTH TLS, PostgreSQL SSLRequest, RDP X.224 Connection Request/Confirm on port 3389). pqprobe runs that dialogue on every probe connection and then the usual TLS probes. Fail: the server's own reply showed that no upgrade is possible, so the port carries the protocol in plaintext and no key exchange, post-quantum or not, protects it. Pass: the upgrade worked. Unknown: it did not complete (a temporary refusal, a timeout, a reset, a reply that was not understood).",
		Fix:   "Enable the server's TLS support and advertise it (Postfix: smtpd_tls_security_level = may with a certificate; Exim: tls_certificate and tls_advertise_hosts; Dovecot: ssl = yes; vsftpd: ssl_enable=YES; ProFTPD: TLSEngine on; PostgreSQL: ssl = on; RDP: require TLS/NLA instead of Standard RDP Security), or serve the implicit-TLS port instead (465, 993, 995, 990).",
		Notes: "STARTTLS can be stripped by anyone on the path: an active attacker removes the capability or breaks the upgrade, and an opportunistic client then carries on in plaintext. A post-quantum key exchange only matters once the client refuses to continue without TLS (MTA-STS or DANE between mail servers, a require-TLS setting in clients). The dialogue stops at the upgrade: no login, no mail and no query is sent. Every probe opens its own connection, so --per-target defaults to 2 on these ports; raise --timeout or set --helo for a slow or picky greeter. A refusal is concluded only from the server's own reply, never from a timeout or a dropped connection, and a failing control endpoint resets it to unknown."},
	{ID: "TLS-GROUP-PREF", Why: "Who decides the group when a client offers both X25519MLKEM768 and X25519 with a key share for each. A server that ranks the hybrid first gives it to every client that offers it; a server that follows the client's order gives it only to clients that list it first (browsers do); a server that ranks X25519 above the hybrid keeps every client classical. The check sends the two hellos in opposite order and compares the chosen groups.",
		Fix:   "Put the hybrid group before X25519 in the server's group preference. " + nginxFix,
		Notes: "Runs only when a hybrid group was accepted, and compares the first accepted hybrid in the order X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Unlike TLS-KEX-NEGOTIATED the hello carries a share for both groups, so the server's own ranking shows."},
	{ID: "TLS-HRR", Why: "A client that lists the hybrid group but sends only an X25519 share can still reach the hybrid if the server answers with a HelloRetryRequest naming it. A server that simply uses the X25519 share keeps that client classical. Pass means the HelloRetryRequest was sent and the retried handshake completed.",
		Fix: "Nothing to do on Pass or Info. On Warn, compare the server with openssl s_server -groups X25519MLKEM768:X25519 and update the TLS stack or the proxy in front of it.",
		Notes: "Runs only when a hybrid group was accepted. The retried ClientHello follows RFC 8446 (transcript hash replaced by a message_hash entry) and the server Finished is verified, so Pass proves the retried key exchange. " +
			"Info with the x25519 share used is a server policy choice, unless the server is configured to prefer the hybrid: OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 " +
			"never send the HelloRetryRequest when the group list starts from DEFAULT and is then edited (CVE-2026-2673, fixed in 3.5.6 and 3.6.2)."},
	{ID: "TLS-MLKEM-EKCHECK", Why: "RFC 10024 requires a TLS server to run the encapsulation-key check of FIPS 203 section 7.2 on the client's ML-KEM key (every coefficient below q = 3329) and to abort with illegal_parameter when it fails. A server that skips it encapsulates to a key that is not a valid ML-KEM key; that says little about the server's own secrets, but it shows the ML-KEM implementation misses an input check the standard makes mandatory.",
		Fix:   "Update the TLS library. OpenSSL 3.5+, BoringSSL, Go 1.24+ and AWS-LC run the check.",
		Notes: "Thorough profile, only when a hybrid group was accepted: one raw ClientHello offering that group with a key share whose ML-KEM key has 4095 as its first coefficient. Pass on any alert (illegal_parameter is the one RFC 10024 names), fail when the server answers with a ServerHello for the group, unknown otherwise. The share has no private key behind it, so nothing is derived either way."},
	{ID: "TLS-HRR-FORCED", Why: "A client that lists only the hybrid group and sends no key share can only proceed through a HelloRetryRequest. A server that refuses it, although it accepts the group when a share is sent, cannot serve clients that do not pre-send a hybrid share.",
		Fix:   "Enable HelloRetryRequest handling in the server or in the proxy in front of it, or update the TLS stack.",
		Notes: "Thorough profile only. A refusal counts only because the same server completed a hybrid handshake; timeouts and resets are unknown."},
	{ID: "TLS-PURE-MLKEM768", Why: "Pure ML-KEM-768 (group 0x0201) has no classical component, so its security rests on ML-KEM alone. Hybrid groups are the deployed choice; refusing the pure group is informational. Acceptance counts as post-quantum key exchange and can make the mode pure-pq-required.",
		Fix:   "Optional: add MLKEM768 to the server's group list where the TLS library supports it (the tool's own tests ran against an OpenSSL server started with openssl s_server -groups MLKEM768).",
		Notes: "The server Finished is verified, so Pass proves both sides derived the same secret."},
	{ID: "TLS-PURE-MLKEM1024", Why: "Pure ML-KEM-1024 (group 0x0202), the highest ML-KEM parameter set. Same reading as TLS-PURE-MLKEM768.",
		Fix:   "Optional: add MLKEM1024 to the server's group list where the TLS library supports it.",
		Notes: "Thorough profile only. Does not count as the SecP384r1MLKEM1024 hybrid for TLS-NSA-LIST."},
	{ID: "TLS-PURE-MLKEM512", Why: "Pure ML-KEM-512 (group 0x0200), the smallest ML-KEM parameter set (NIST security category 1) and the one with the lowest margin of the three. Same reading as TLS-PURE-MLKEM768. Acceptance counts as post-quantum key exchange.",
		Fix:   "Optional: nothing is required. Keep X25519MLKEM768 (and SecP384r1MLKEM1024 where a policy asks for it) for the clients that matter and enable MLKEM512 only on purpose.",
		Notes: "Thorough profile only. Go has no ML-KEM-512, so pqprobe sends an encapsulation key that passes the FIPS 203 input checks (length and coefficient range) but has no private key behind it, and stops at the ServerHello. Pass means the server selected the group and sent a 768-byte share (evidence server_key_share); it is not a completed handshake and the server Finished is not verified. A server that offers only this group never completes a handshake with pqprobe, so its refusals of the other groups cannot be attributed and its mode stays unknown. Checked against OpenSSL 4.1.0 (s_server -groups MLKEM512)."},
	{ID: "TLS-KEX-KYBER-DRAFT", Why: "X25519Kyber768Draft00 (group 0x6399) is the pre-standard hybrid that browsers offered before X25519MLKEM768. It is obsolete and not compatible with the final ML-KEM. A server that still accepts it is not made weaker by that, but it points at an old TLS stack or configuration, and clients that only know the final groups never use it.",
		Fix:   "Enable X25519MLKEM768 and take X25519Kyber768Draft00 out of the server's group list (OpenSSL: Groups = X25519MLKEM768:X25519; Go: leave tls.Config.CurvePreferences unset).",
		Notes: "Thorough profile only; it never changes the posture or the mode. pqprobe sends an X25519 key and an ML-KEM-768 encapsulation key (the same encoding as a Kyber768 public key) with no private key behind them, and stops at the ServerHello. Info means the server selected the group and sent a 1120-byte share (evidence server_key_share). The share layout (X25519 first) follows draft-tls-westerbaan-xyber768d00; the tests check the sizes and that both halves are valid keys. Checked live on 2026-12-04: cloudflare.com and pq.cloudflareresearch.com selected the group and answered with a 1120-byte share. No handshake was completed with it, so the layout is confirmed only as far as the ServerHello."},
	{ID: "TLS-MLDSA", Why: "Whether the server can authenticate with an ML-DSA certificate. The probe sends a ClientHello whose signature_algorithms lists only ML-DSA-44, -65 and -87. Almost every server refuses today because public CAs do not issue ML-DSA certificates yet, so a refusal is informational. Pass means the handshake completed and the server signed with an ML-DSA scheme; the detail says whether the CertificateVerify signature verified with the certificate's ML-DSA key. A signature that does not verify is a warning: a broken server, or something on the path.",
		Fix:   "Nothing is required today. To test a post-quantum chain, a private CA can issue ML-DSA certificates (OpenSSL 3.5+ generates ML-DSA keys).",
		Notes: "Thorough profile only. The schemes follow draft-ietf-tls-mldsa and may change before the RFC; servers built against an older draft would refuse the probe even if they support ML-DSA. The signature check was confirmed against OpenSSL 4.1.0 (ML-DSA-65, pure, empty context)."},
	{ID: "TLS-CERT-COMPRESSION", Why: "Whether the server supports RFC 8879 TLS 1.3 certificate compression (brotli, zstd or zlib). Post-quantum ML-DSA certificate chains are much larger than classical ECDSA or RSA chains, so certificate compression helps avoid extra round trips and middlebox fragmentation.",
		Fix:   "Enable TLS 1.3 certificate compression (brotli or zstd) where your TLS stack supports RFC 8879.",
		Notes: "Thorough profile only; advisory and never changes the posture. pqprobe offers brotli, zstd and zlib; zlib certificates are also decompressed and parsed, while brotli and zstd record the negotiated algorithm without external dependencies."},
	{ID: "TLS-QUIC-PQ", Why: "Whether the target speaks QUIC v1 (HTTP/3, ALPN h3) on UDP and accepts X25519MLKEM768 over it. A hybrid ClientHello spans two QUIC Initial UDP datagrams, so a server or path that handles TCP TLS 1.3 can still fail or fall back to classical X25519 over QUIC.",
		Fix:   "Enable X25519MLKEM768 on the QUIC/HTTP3 listener, and ensure firewalls or load balancers on the path allow multi-packet QUIC Initial datagrams.",
		Notes: "Thorough profile only, on the target's own port number over UDP; skipped with STARTTLS and when connections go through a proxy (UDP would bypass it; the report says so). Advisory: it never changes the TCP posture or mode. Stops at the server's Initial ServerHello (evidence server_key_share or hello_retry_request), so the server's Finished is not verified. A silent or transport-closed hybrid attempt is repeated (--retries) before the single-datagram X25519 comparison; warn needs the small hello answered and the large one never. A Retry is followed only when its RFC 9001 integrity tag verifies. Checked live on 2026-12-10 against Cloudflare, Google, Meta, nginx, LiteSpeed and Fastly (all X25519MLKEM768)."},
	{ID: "TLS-LARGE-CH", Why: "A hybrid ClientHello is about 1.5 KB, more than twice a classical one, and often spans two TCP segments. Some load balancers, middleboxes and TLS-inspecting firewalls read only the first segment and drop or reset the connection, so hybrid key exchange fails for clients behind them although the server supports it. The check pads a classical ClientHello to 1900 bytes and compares it with the small classical control and with the hybrid probe, so only the size differs.",
		Fix:   "Find the device that fails on large ClientHello messages (compare a capture from the client side with one on the server) and update or reconfigure it.",
		Notes: "Runs in the thorough profile, and automatically when a hybrid probe got no answer while a small classical ClientHello was answered. The padded hello copies that small one (X25519 only, or every classical group for a server without X25519), so only the size differs. The result describes the network path from where pqprobe runs; clients on another path can behave differently."},
	{ID: "TLS-SPLIT-CH", Why: "RFC 8446 section 5.1 lets a handshake message span several TLS records, and a ClientHello larger than one record (16 KB) has to. Clients send today's hybrid ClientHellos in one record, but some firewalls, load balancers and TLS parsers read only the first record and drop or reset a ClientHello that spans more, which would break larger post-quantum ClientHellos on that path. The check sends the padded classical ClientHello of TLS-LARGE-CH again, split across 512-byte records, so only the record boundaries differ.",
		Fix:   "Find the device that cannot reassemble a ClientHello spanning several TLS records (compare a capture from the client side with one on the server) and update or reconfigure it.",
		Notes: "Runs in the thorough profile. pass: the split hello was answered like the unsplit one. warn: it got no answer, or an alert, while the unsplit one got a ServerHello. info: the split hello was answered although the unsplit one was not (the path drops large records; see TLS-LARGE-CH). unknown: the unsplit hello was not answered, so there is no control. The result describes the network path from where pqprobe runs."},
	{ID: "TLS-10-ACCEPTED", Why: "TLS 1.0 is deprecated (RFC 8996). It has no PQ key exchange, so a server that still accepts it serves old clients with classical key exchange and the cipher suites of that era.",
		Fix:   "nginx: ssl_protocols TLSv1.2 TLSv1.3; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3; OpenSSL: MinProtocol = TLSv1.2.",
		Notes: "Probed with a raw hello: a ServerHello at that version means accepted, a protocol_version or handshake_failure alert or a ServerHello at a higher version means refused, a timeout or reset is unknown. Warn when accepted, Pass when refused."},
	{ID: "TLS-11-ACCEPTED", Why: "TLS 1.1 is deprecated (RFC 8996). Same reading as TLS-10-ACCEPTED.",
		Fix:   "As TLS-10-ACCEPTED.",
		Notes: "Warn when accepted, Pass when refused."},
	{ID: "TLS-SSL3-ACCEPTED", Why: "SSL 3.0 is prohibited (RFC 7568) and broken by POODLE. A server that answers an SSL 3.0 hello is badly misconfigured.",
		Fix:   "As TLS-10-ACCEPTED, and check that nothing in front of the server re-enables it.",
		Notes: "Thorough profile only. Fail when accepted, Pass when refused."},
	{ID: "TLS-CERT-CHAIN", Why: "Rates the weakest non-root certificate in the served chain, leaf and intermediates: a chain is only as post-quantum as its weakest link. Tiers: post-quantum (ML-DSA, SLH-DSA), interim (P-384, P-521, RSA 3072 and up), rsa-2048, non-cnsa-ecc (P-256, Ed25519, Ed448), weak (RSA under 2048 bits, SHA-1 or MD5 signature, DSA).",
		Fix: "Ask the CA for P-384 (or RSA 3072+) intermediates and use a P-384 leaf key where the policy matters. Replace weak certificates now. No public CA issues ML-DSA certificates yet.",
		Notes: "A root served in the chain is ignored: clients take trust anchors from their own store. The detail lists each certificate's key and the algorithm its issuer signed it with; the signature on the topmost certificate shows the family of the root's key even though the root is not sent. " +
			"When every rated key is post-quantum but a certificate carries a classical signature from an unrated issuer (a classical root above post-quantum certificates), the result is info, not pass, and the report's auth is classical: the path still rests on a classical signature. " +
			"Trust is checked with Go's verifier against this machine's system roots: a failure is reported as 'does NOT verify' with the error, plus a note when the server did not send the leaf's issuer (an incomplete chain, which browsers often repair by fetching the issuer and pqprobe does not). A private CA installed in the system store counts as trusted here. Where verification cannot run (an algorithm crypto/x509 does not verify, such as post-quantum or Ed448, or no system roots), the detail says nothing about trust and --score marks the chain 'trust not verified'. Signatures are not attackable retroactively, so this is migration lead time, not harvest-now-decrypt-later. Info with a Fix becomes a warning only under --policy cnsa."},
	{ID: "TLS-CERT-LIFETIME", Why: "Compares the leaf's validity period with the CA/Browser Forum limit for publicly trusted certificates: 398 days before 2026-03-15, 200 days from 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15. Automated renewal is the precondition for replacing certificates quickly when post-quantum certificates become available.",
		Fix:   "Automate issuance and renewal (ACME).",
		Notes: "Pass at 100 days or less; info above that while the lifetime is within the limit that applied when the certificate was issued. Over that limit it is a warning when the chain verifies against this machine's system roots, and informational otherwise. A chain that does not verify may be from a private CA (not bound by the schedule), may be incomplete as served, or may end at a root this machine lacks; pqprobe cannot tell these apart, so it does not apply the public limit. A private CA installed in the system store is treated as public. An expired chain is a failure."},
	{ID: "SSH-KEX-PQ", Why: "The server lists a PQ hybrid key exchange (mlkem768x25519-sha256 or sntrup761x25519-sha512) in its KEXINIT. " + nistSource,
		Fix: sshFix, Notes: "Read from the unauthenticated KEXINIT: it shows what is offered, not what works or what a given client negotiates. SSH-KEX-CONFIRMED tests that the exchange works; SSH-CLIENT-OUTCOMES shows what stock clients negotiate."},
	{ID: "SSH-KEX-PQ-FIRST", Why: "Informational. SSH negotiates by the client's preference list (RFC 4253 section 7.1): the first algorithm in the client's list that the server also supports wins, whatever order the server lists. A classical method listed first on the server does not make clients choose it.",
		Fix:   "No change is needed for correctness; see SSH-CLIENT-OUTCOMES for what clients negotiate.",
		Notes: "Never changes the posture. Kept as an ID so existing CI matches keep working."},
	{ID: "SSH-KEX-CONFIRMED", Why: "pqprobe opens a connection that offers only this hybrid method, sends the client init (PQ public key plus the classical public key) and reads the server's reply. The server's host-key signature covers the exchange hash, which includes the shared secret, so a verified signature proves the server derived the same secret: the hybrid exchange works, it is not merely listed. The connection is dropped before NEWKEYS; nothing is authenticated. pass/completed_handshake: signature verified. pass/server_key_share: well-formed reply but a host-key type pqprobe cannot verify. warn: malformed reply or a signature that did not verify, meaning the server and pqprobe disagree on the exchange. fail/controlled_comparison: the server ended the exchange after the init while another exchange with it completed. unknown: a refusal with nothing to compare against, or a network fault. info: advertised but not runnable.",
		Fix:   "Read the sshd log at LogLevel DEBUG for why the exchange ended and check Match blocks that set KexAlgorithms for your source address. Cross-check with a real client: ssh -vv -o KexAlgorithms=<method> <host>",
		Notes: "Verifies ssh-ed25519, ecdsa-sha2-nistp256/384/521 and rsa-sha2-256/512 host keys, and the post-quantum ssh-mldsa44-ed25519 composite under both its 10.6 name and its 10.4/10.5 name ssh-mldsa44-ed25519@openssh.com (offered first; checked against OpenSSH 10.5p1 and 10.6p2 host keys). Certificates and SHA-1 ssh-rsa are not verified. Checked against OpenSSH 10.5p1 for mlkem768x25519-sha256, mlkem768nistp256-sha256 and sntrup761x25519-sha512 under both its names, and against OpenSSH 9.6p1 (Ubuntu 24.04) for sntrup761x25519-sha512@openssh.com, with a curve25519-sha256 control. sntrup761 is implemented in pqprobe (Go's standard library has none) for ephemeral client keys; a server listing both sntrup761 names gets one exchange. mlkem1024nistp384-sha384 is checked only against pqprobe's own test server written from RFC 10042: UNVERIFIED against a real implementation. A refusal is a failure only when another exchange with the same server completed; a connection that is merely closed is repeated once first. A scan reads the KEXINIT on one connection, opens one more per advertised hybrid it can run, adds one control exchange after a refusal, and adds one classical exchange for SSH-HOSTKEY-KNOWN when known_hosts is in use and no exchange verified a host key."},
	{ID: "SSH-CLIENT-OUTCOMES", Why: "SSH negotiates by the client's preference list (RFC 4253 section 7.1). This applies the stock KexAlgorithms defaults of OpenSSH generations to the server's advertised list and shows which method each would negotiate. The status follows the newest generation: warn means the server advertises hybrids that stock OpenSSH 10 clients do not offer (for example only mlkem768nistp256-sha256), so they negotiate classical.",
		Fix:   "Also offer mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com so stock clients get a hybrid.",
		Notes: "Derived from the advertised list, not observed. The 10.0+ list is the one the OpenBSD ssh_config manual prints now; the notes say mlkem768x25519-sha256 arrived in 9.9 and became first in 10.0, and sntrup761x25519-sha512@openssh.com became the default in 9.0. A client with its own KexAlgorithms, and distribution builds with other defaults, can differ."},
	{ID: "SSH-REQUIRE", Why: "Gate for --require cnsa2 on SSH targets (exit 2 on fail, 3 when undecided): a key exchange with mlkem1024nistp384-sha384 whose host-key signature verifies, with pqprobe offering only ssh-mldsa87-p384, ecdsa-sha2-nistp384 and ecdsa-sha2-nistp521. ECDSA counts as the CNSA 1.0 key allowed during the transition.",
		Fix:   "Offer mlkem1024nistp384-sha384 (check ssh -Q kex: not every OpenSSH build has it) and an ssh-mldsa87-p384 host key (OpenSSH development tree) or, during the transition, an ECDSA P-384 one.",
		Notes: "Runs in every profile when --require cnsa2 is given. RSA host keys are not counted, because the gate does not check their size. hybrid and pq-only stay TLS-only."},
	{ID: "SSH-LEGACY-ALGS", Why: "Classical hygiene next to the post-quantum checks: SHA-1 key exchanges and ssh-rsa signatures, 3DES and other 64-bit block ciphers, single DES, RC4 and MD5 MACs in the server's lists. " +
		"NIST IR 8547 (October 2026) disallows 112-bit symmetric algorithms after 2030 and SHA-1 in validated modules after 2030. OpenSSH removed most of these from its defaults years ago, so their presence usually means an old build or an explicit list.",
		Fix:   "Subtract them in sshd_config, e.g. KexAlgorithms -diffie-hellman-group14-sha1, HostKeyAlgorithms -ssh-rsa, Ciphers -3des-cbc, MACs -hmac-sha1,hmac-sha1-etm@openssh.com; then reload sshd.",
		Notes: "Read from the advertised KEXINIT lists, so it shows what a client could negotiate, not what anyone does. hmac-sha1 is still sound as a MAC today; it is listed because SHA-1 is being retired. Advisory: it never changes the posture."},
	{ID: "SSH-KEX-NSA-LIST", Why: "Advisory check, same basis as TLS-NSA-LIST. Passes when mlkem1024nistp384-sha384 is offered.",
		Fix: "Offer mlkem1024nistp384-sha384 where your OpenSSH build has it (ssh -Q kex).",
		Notes: nsaSource + " mlkem1024nistp384-sha384 is not in every build: the OpenSSH 10.5p1 of macOS 27.2.1 lists mlkem768x25519-sha256 and mlkem768nistp256-sha256 but not this one (checked with ssh -Q kex). " +
			"OpenSSH's own post-quantum page names only mlkem768x25519-sha256 and sntrup761x25519-sha512."},
	{ID: "SSH-HOSTKEY-PQ", Why: "A PQ host-key algorithm protects against signature forgery at connect time. Authentication is the later migration step; key exchange comes first. " +
		"Three things are kept apart: offered (the server lists it in KEXINIT), used by default clients (derived: OpenSSH 10.6 and later list ssh-mldsa44-ed25519 last in their default HostKeyAlgorithms, " +
		"so a stock client picks it only when the server offers no classical host key; 10.4 and 10.5 do not offer it by default at all), and observed (evidence completed_handshake: pqprobe offered it first " +
		"and the server's signature over the exchange hash verified). Whether the key is the one you trust is SSH-HOSTKEY-KNOWN.",
		Fix: "OpenSSH 10.6 (2026-10-06) enables ssh-mldsa44-ed25519. Keys generated with the earlier experimental name (10.4/10.5, @openssh.com suffix) must be regenerated. " +
			"Clients use it when they list it first (ssh_config: HostKeyAlgorithms ^ssh-mldsa44-ed25519) or when the server offers no other host key, which locks out clients older than 10.6.",
		Notes: "The 10.6 name and default order are those of OpenSSH's source (ssh-mldsa-eddsa.c, myproposal.h); check what your build offers with ssh -Q key. " +
			"ssh also prefers key types that known_hosts already holds for the host, which keeps an existing classical key in use longer than the derived pick suggests. " +
			"The ML-DSA host-key algorithms are not standardized yet (draft-ietf-sshm-composite-sigs is in progress), so the names and encodings can still change; " +
			"OpenSSH's ssh-mldsa87-p384 is newer than ssh-mldsa44-ed25519 and not yet in a release."},
	{ID: "SSH-HOSTKEY-KNOWN", Why: "A verified host-key signature proves that the server holds the private key of the host key it sent; it does not prove that this is the server you meant (a man in the middle with its own key passes that test too). This compares the key with known_hosts, the keys you already trust. pass: the key matches a known_hosts line. warn: known_hosts holds a different key of the same type for this host (the key was replaced, or the path leads elsewhere). fail: the key is marked @revoked. info: the host is not in known_hosts, known_hosts holds only other key types, or it trusts a certificate authority for the host.",
		Fix:   "On a warn, compare the server's fingerprint out of band (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub on the server) before you run ssh-keygen -R <host>.",
		Notes: "Only a key from an exchange whose signature verified is compared; a server with no runnable ML-KEM hybrid (sntrup761 only, or classical only) gets one classical exchange for that purpose. Reads those of ssh's default files that exist (~/.ssh/known_hosts, ~/.ssh/known_hosts2, and on Unix /etc/ssh/ssh_known_hosts and /etc/ssh/ssh_known_hosts2), or only the file given with --known-hosts (\"none\" turns it off); with several files, results name the file and line. Hashed entries (HashKnownHosts), pattern lists, * and ? wildcards, !negation and [host]:port entries are understood, matching ssh. The host's IP is looked up only when the target names one (--all-ips, Nmap input): ssh's CheckHostIP is off by default. The host-key types known_hosts holds for the target are offered first, as ssh does, so the server signs with a key that can be compared. Host certificates are not requested, so @cert-authority lines are reported but not checked. Not run in the quick profile (no confirming exchange). Checked against OpenSSH 10.5p1 with a file hashed by ssh-keygen -H, and against the OpenSSH 9.6p1 sshd of an Ubuntu 24.04 server."},
	{ID: "SSHD-CONFIG", Why: "pqprobe local --sshd reads the SSH server's effective configuration with sshd -T: the result of sshd_config, its Include files and the built-in defaults, and with --sshd-match the Match blocks for that connection.",
		Fix:   "Run as root (sudo pqprobe local --sshd): sshd -T loads the host keys. With --sshd-config a private configuration whose host keys you can read works without root.",
		Notes: "unknown when sshd is missing or sshd -T printed no configuration (no host keys, no permission, a syntax error); the raw line shows sshd's own message."},
	{ID: "SSHD-KEX", Why: "Whether the server's effective KexAlgorithms allows a PQ hybrid. pass: mlkem768x25519-sha256 or sntrup761x25519-sha512 is allowed (what stock OpenSSH clients offer). warn: only other hybrids (mlkem768nistp256-sha256, mlkem1024nistp384-sha384), which stock clients do not offer, so they negotiate classical. fail: no hybrid.",
		Fix:   sshFix,
		Notes: "The client's preference list decides which allowed method is used, so the order here does not matter. The remote pqprobe ssh probe shows what a connection from one place is actually offered; a Match block for other addresses can differ (use --sshd-match)."},
	{ID: "SSHD-HOSTKEYS", Why: "The types of the configured host keys, read from their .pub files (the private keys are never read). A post-quantum host key protects against signature forgery at connect time; key exchange is the first step of the migration.",
		Fix:   "OpenSSH 10.6 and later support ssh-mldsa44-ed25519 host keys; check ssh -Q key on the server. A post-quantum key is used only if HostKeyAlgorithms allows its algorithm (otherwise warn).",
		Notes: "The report's auth is pq when every host key is post-quantum and allowed, pq-available when some are, classical when none are, unknown when a .pub file could not be read."},
	{ID: "SSHD-PUBKEY-PQ", Why: "Whether PubkeyAcceptedAlgorithms lets users log in with a post-quantum key type (ssh-mldsa44-ed25519).",
		Fix: "Informational. Allow the type once clients have post-quantum keys."},
	{ID: "SSH-KEX-STRICT", Why: "Strict KEX (kex-strict-s-v00@openssh.com) is the Terrapin mitigation; unrelated to PQ but cheap to check in the same read.",
		Fix: "Upgrade OpenSSH to a release with strict KEX."},
	{ID: "SSH-VERSION", Why: "OpenSSH 9.0+ defaults to sntrup761x25519; 10.0+ defaults to mlkem768x25519. Older servers have no PQ KEX at all.",
		Fix: "Upgrade OpenSSH."},
	{ID: "OVPN-SESSION", Why: "OpenVPN carries its TLS session inside its own control-channel packets, so the TLS probes first open an OpenVPN session: a hard reset that the server answers. Every TLS result of the report depends on it.",
		Fix:   "On unknown: check the port and protocol (openvpn:// is UDP, openvpn+tcp:// is TCP). A server with tls-auth or tls-crypt drops packets without its key, so probe it with the client profile: pqprobe openvpn --live client.ovpn.",
		Notes: "Each TLS probe is a new OpenVPN session that stops at the TLS handshake: no client certificate is presented and nothing authenticates. The server logs a failed TLS handshake for each when its hand-window expires. tls-auth, tls-crypt and tls-crypt-v2 keys come only from a profile; key material is never printed."},
	{ID: "OVPN-TLS-GROUPS", Why: "tls-groups sets the TLS key-exchange groups of OpenVPN's control channel. A list without a post-quantum group turns the hybrid off even on OpenSSL 3.5+; a list that puts it after a classical group makes servers prefer the classical one. Without the option the TLS library's default applies (X25519MLKEM768 first from OpenSSL 3.5 on).",
		Fix:   "tls-groups X25519MLKEM768:X25519 (FIPS mode: SecP256r1MLKEM768:secp256r1), or remove the option on OpenSSL 3.5+.",
		Notes: "Reads OpenSSL group-list syntax (\":\" and \"/\" separators, ?, * and - prefixes, DEFAULT). Without the option the posture is unknown: it depends on the TLS library on both ends, which pqprobe local (LOCAL-OPENVPN) and --live show."},
	{ID: "OVPN-TLS-VERSION", Why: "Hybrid key exchange exists only in TLS 1.3, so tls-version-max 1.2 turns it off; tls-version-min 1.3 refuses classical-only TLS 1.2 clients.",
		Fix: "Remove tls-version-max; set tls-version-min 1.3 once every client supports it."},
	{ID: "OVPN-TLS-WRAP", Why: "tls-crypt and tls-crypt-v2 encrypt the whole control channel, TLS handshake included, with a pre-shared key (AES-256-CTR and HMAC-SHA256). A recording attacker then needs that key before the classical key exchange is even visible, which is why a classical configuration with tls-crypt is rated partial, like a static WireGuard PSK. tls-auth only authenticates.",
		Fix:   "Use tls-crypt-v2 (a key per client) and an OpenSSL 3.5+ build for the post-quantum key exchange itself.",
		Notes: "None of the three is a post-quantum key exchange. A tls-crypt key sits in every client profile, so one leaked profile exposes the handshake of every session."},
	{ID: "OVPN-DATA-CIPHERS", Why: "The data-channel cipher and HMAC are symmetric, which a quantum attacker does not weaken in practice; this lists legacy choices: 64-bit block ciphers (Blowfish, 3DES, CAST5), cipher none, auth none and SHA-1. NIST IR 8547 disallows 3DES and SHA-1 in validated modules after 2030.",
		Fix: "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305, no data-ciphers-fallback, auth SHA256 or stronger."},
	{ID: "OVPN-CERT", Why: "The certificate keys in or named by the file (cert, ca, extra-certs) authenticate the server and the clients. Signatures are not exposed to recording, so this is migration lead time: NIST IR 8547 deprecates classical keys after 2030. A private PKI is outside the browser root programs.",
		Fix:   "Plan ML-DSA certificates once both ends' TLS library supports them (OpenSSL 3.5+); until then ECDSA P-384 or RSA 3072+.",
		Notes: "Certificates are public and their subjects are shown; private keys are never read for display."},
	{ID: "OVPN-CONF-PERMS", Why: "A profile with inline keys (<key>, <tls-crypt>, <tls-crypt-v2>, <tls-auth>, <secret>) must not be readable by other users.",
		Fix: "chmod 600 <file>"},
	{ID: "OVPN-SECRET", Why: "Static-key mode (secret) has no TLS: the data channel uses the pre-shared key directly, with no forward secrecy. It needs no quantum computer to break, only the key; one leak exposes every recorded session. OpenVPN 2.6 deprecates it.",
		Fix: "Move to TLS mode with OpenSSL 3.5+ (X25519MLKEM768) and tls-crypt-v2."},
	{ID: "IKE-SA-INIT", Why: "Whether the IKEv2 responder answers IKE_SA_INIT, and what it selects from classical proposals (curve25519, ecp256/384/521, modp2048/3072/4096 with AES-GCM, ChaCha20-Poly1305 or AES-CBC).",
		Fix:   "On unknown: check that UDP 500 (or 4500) reaches the responder and that it accepts IKE_SA_INIT from this address.",
		Notes: "Every IKE probe is one IKE_SA_INIT request and its response; nothing goes further, so no IKE SA is authenticated or installed. Requests carry NAT detection, fragmentation and signature-hash notifies like a normal initiator. Port 4500 adds the non-ESP marker. UDP cannot go through --socks5."},
	{ID: "IKE-KE-HYBRID", Why: "Post-quantum IKEv2 adds ML-KEM as an additional key exchange (RFC 9370, draft-ietf-ipsecme-ikev2-mlkem: ML-KEM-512, -768, -1024 are methods 35, 36, 37) next to the classical one of IKE_SA_INIT, run in IKE_INTERMEDIATE. This offers proposals that require ML-KEM in the first additional slot (ADDKE1) and reads whether the responder selects one.",
		Fix:   "strongSwan 6.0+: proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768 before the classical proposals; the slot must match on both peers.",
		Notes: "Evidence sa_selected: the responder chose the transform in its IKE_SA_INIT response; the ML-KEM bytes themselves are exchanged in IKE_INTERMEDIATE, which is not run. A responder that uses ML-KEM only in another slot (ke2_ with something else in ke1_) does not match these proposals."},
	{ID: "IKE-KE-NEGOTIATED", Why: "What an initiator gets when it offers proposals with ML-KEM first and classical proposals after, as a migrating client does. A responder that prefers its own order can still pick the classical proposal.",
		Fix: "Put the ML-KEM proposals first in the responder's configuration (strongSwan prefers the configured order by default)."},
	{ID: "IKE-MODE", Why: "How the responder treats initiators with and without ML-KEM: hybrid-preferred (both served, ML-KEM chosen when offered), hybrid-required (initiators without ML-KEM refused), classical-preferred, classical-only, pure-pq-required. " + nistSource,
		Fix: "Informational. hybrid-preferred is the usual target today; hybrid-required fits closed deployments where every peer is upgraded."},
	{ID: "IKE-PURE-MLKEM", Why: "ML-KEM as the only key exchange of IKE_SA_INIT, with no classical part. draft-ietf-ipsecme-ikev2-mlkem allows it, but an ML-KEM-1024 IKE_SA_INIT exceeds a 1500-byte MTU and cannot be fragmented by IKEv2, so the hybrid form is usual.",
		Fix:   "Nothing required; prefer the hybrid form (IKE-KE-HYBRID).",
		Notes: "Thorough profile only. Pass needs a KE payload of the ciphertext size FIPS 203 defines (1088 or 1568 bytes)."},
	{ID: "IKE-INTERMEDIATE", Why: "RFC 9370's additional key exchanges run in the IKE_INTERMEDIATE exchange (RFC 9242); a responder that does not announce it cannot do ML-KEM next to the classical key exchange.",
		Fix: "Update the IKE daemon (strongSwan 6.0+)."},
	{ID: "IKE-FRAGMENTATION", Why: "ML-KEM ciphertexts and certificate chains make IKE_INTERMEDIATE and IKE_AUTH messages larger than a 1500-byte MTU. IKEv2 fragmentation (RFC 7383) splits them itself; without it they depend on IP fragmentation, which many networks drop.",
		Fix: "Enable IKEv2 fragmentation (strongSwan: fragmentation = yes, the default)."},
	{ID: "IKE-PPK", Why: "RFC 8784 mixes a post-quantum preshared key (PPK) into the IKE and Child SA keys, a post-quantum protection that needs no new algorithm, like a WireGuard PSK. A responder that supports it answers USE_PPK.",
		Fix:   "Optional: configure PPKs (strongSwan: ppk_id and ppk_required) where peers can share one securely.",
		Notes: "Informational and never part of the posture: whether a PPK is configured for a given peer is not visible before authentication."},
	{ID: "IKE-REQUIRE", Why: "The --require gate for IKE targets. hybrid: an initiator offering ML-KEM first gets it. pq-only: as hybrid, and classical-only initiators are refused. cnsa2: ecp384 (or ecp521) with ML-KEM-1024 as additional key exchange is accepted from a proposal limited to AES-256-GCM and SHA-384/512.",
		Fix: "strongSwan: proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024 for CNSA 2.0."},
	{ID: "WG-PSK", Why: "WireGuard's handshake is Curve25519 only. A 256-bit preshared key is mixed into the key derivation, so session keys do not depend on Curve25519 alone: the one in-protocol mitigation. A file can only show a static PSK, so the best posture a config earns is partial (see WG-PSK-STATIC).",
		Fix: "Add PresharedKey to every peer ([Peer] in wg-quick configs); generate with wg genpsk.",
		Notes: "Fail also when the PSK is all zero, not a base64 32-byte key, or equal to a peer's public key or the interface private key (then it is not a separate secret). " +
			"A peer without PresharedKey is unknown, not a failure, when a PreUp/PostUp hook mentions rosenpass: Rosenpass sets the PSK at runtime, which only wireguard live can see. Another tool that sets PSKs at runtime (NetBird, a script) is not recognised in a file."},
	{ID: "WG-PSK-REUSE", Why: "The same PSK on several peers means one leaked config exposes them all.", Fix: "One PSK per peer pair."},
	{ID: "WG-PSK-PATTERN", Why: "The PSK has fewer than 8 distinct byte values. A random 32-byte key has that pattern with a probability of about 1 in 10^37, so the key was typed or derived by hand and may be guessable.",
		Fix:   "Replace it with the output of wg genpsk on both ends.",
		Notes: "Only this pattern is detected. pqprobe cannot measure the randomness of one key, so a key without the pattern can still be weak (derived from a password, reused from elsewhere)."},
	{ID: "WG-PSK-STATIC", Why: "A PSK that never changes protects recorded traffic only while it stays secret, and only if it was never sent over a channel a quantum attacker could have recorded (copying it over a classical SSH session, for example). It gives no post-quantum forward secrecy: if it leaks later, every recorded session is exposed. That is why a static PSK is rated partial. Rosenpass runs its own post-quantum key exchange (rosenpass.eu names Classic McEliece and Kyber) and replaces the PSK about every 2 minutes.",
		Fix:   "Run Rosenpass next to WireGuard so the PSK rotates; then pqprobe wireguard live --watch 150s checks the rotation.",
		Notes: "Rotation is detected by hashing the PSK column of wg show; values are never retained or printed. When a PreUp/PostUp hook starts Rosenpass the detail says so, but the file alone cannot show that the PSK is replaced."},
	{ID: "WG-CONF-PERMS", Why: "wg-quick configs contain the private key and PSKs.", Fix: "chmod 600 the file, owned by root."},
	{ID: "WG-CURVE25519", Why: "Advisory check. WireGuard cannot move off Curve25519. A PSK keeps recorded traffic confidential while it stays secret; it does not make the handshake's authentication post-quantum.",
		Fix:   "WireGuard cannot move off Curve25519: keep a PSK on every peer and rotate it with Rosenpass. Traffic that must stay within P-384/ML-KEM-1024 policy cannot use WireGuard.",
		Notes: "Warning only under --policy cnsa."},
	{ID: "WG-LIVE", Why: "State read from the wg tool on this host.", Fix: "See the WG-LIVE-* results."},
	{ID: "WG-LIVE-PSK", Why: "Whether each live peer has a PSK set.", Fix: "As WG-PSK.",
		Notes: "Fail also when the PSK equals the peer's public key or the interface private key."},
	{ID: "WG-LIVE-HANDSHAKE", Why: "A recent handshake shows the peer is actually in use.", Fix: "Check endpoints and keys if it is missing."},
	{ID: "WG-LIVE-ROTATION", Why: "Whether the PSK changed between readings during --watch. A change shows that something replaces the PSK; it does not show what: Rosenpass, NetBird's agent and a script that runs wg set look the same from here.",
		Fix:   "Run a post-quantum PSK exchange (Rosenpass, or NetBird 0.85+ with --enable-pq-mlkem); see WG-PSK-STATIC.",
		Notes: "The posture is pq only when every PSK peer rotated during the watch and every PSK peer is tied to a rosenpass or rp process, or to NetBird reporting a post-quantum PSK for it (WG-ROSENPASS); otherwise it stays partial. A Rosenpass or NetBird ML-KEM setup can look static when --watch is shorter than its interval (about 2 minutes, at each WireGuard rekey): use 150s or more. An idle NetBird tunnel in userspace or netstack mode stops rotating until traffic resumes."},
	{ID: "WG-ROSENPASS", Why: "Which post-quantum PSK exchange runs on this host and which interface it feeds. rosenpass: the interface from its command line (wireguard <dev> <peer>) or from the device keys of its exchange-config file. " +
		"rp: its dev option (default rosenpass0). NetBird: from 0.85 the agent derives the PSK from its own X25519 + ML-KEM-1024 exchange (netbird up --enable-pq-mlkem), renewed at each WireGuard rekey; before that it ran Rosenpass inside itself (--enable-rosenpass, NetBird PR #1153, now deprecated). netbird status --json names the exchange and lists each peer's WireGuard key with whether a post-quantum PSK is established for it. " +
		"pq needs every PSK peer tied: named by a rosenpass process (or covered by an rp device or a rosenpass entry without a peer key), or reported by NetBird with a post-quantum PSK. A peer NetBird reports without one, a peer no process names, or a process whose targets cannot be read leaves the posture partial.",
		Fix: "Install and start Rosenpass for this interface, or on NetBird 0.85+ run netbird up --enable-pq-mlkem on both ends.",
		Notes: "Read with pgrep -x, /proc/<pid>/cmdline (or ps -o args=), the rosenpass config file and netbird status --json; needs root to read other users' processes and configs. " +
			"A tie shows the process is set up for the interface, not that the PSK values come from it. The NetBird JSON field names match the json tags in NetBird's client/status source (checked against 0.85); they have not been read from a live node."},
	{ID: "WG-NETBIRD-PEER", Why: "NetBird's own per-peer report of whether the connection has a post-quantum PSK, from its ML-KEM exchange (0.85+) or Rosenpass. In permissive mode a peer whose other side does not run the exchange falls back to plain WireGuard, with no PSK; in strict mode no traffic flows to it.",
		Fix:   "netbird up --enable-pq-mlkem on both ends (NetBird 0.85+, after netbird down); add --pq-mlkem-strict once every peer supports it. Rosenpass (--enable-rosenpass) is deprecated.",
		Notes: "Read from the per-peer quantumResistance field of netbird status --json (true for either exchange from 0.85), matched to the interface's peers by WireGuard public key; the agent's exchange comes from mlkemEnabled, mlkemStrict, quantumResistance and quantumResistancePermissive. The field names match NetBird's client/status source; not yet read from a live node."},
	{ID: "TS-PROTOCOL", Why: "Tailscale 1.106.3 and later add an ephemeral ML-KEM-768 step to the WireGuard operations of their own handshake (Tailscale calls it a protocol change; standard WireGuard is unchanged) between nodes that both run it, and fall back to the standard WireGuard handshake when either node is older. It covers key exchange only: authentication stays classical.",
		Fix: "Upgrade all nodes to 1.106.3 or later.",
		Notes: "Reads each peer's LastProtocol from tailscale status --json (1.106.6 and later, kept after the session ends), else Protocol (1.106.4 and later, set only while a session is up), the order tailscale status itself uses. wg-v1-ts-pqh-v1 is the hybrid and wg-v1 the standard handshake; tailscale status --verbose shows the hybrid as hybrid-pq. " +
			"The field names and values match Tailscale's ipn/ipnstate source; they have not been read from a live node with a hybrid session. Offline peers are not rated, and a peer with no session since tailscaled started has no label."},
	{ID: "LOCAL-OPENSSH", Why: "Local client version decides which PQ KEX it can offer.", Fix: "OpenSSH 10.0+ for mlkem768x25519; macOS ships its own OpenSSH, see SSH-CLIENT-KEX-SUPPORT."},
	{ID: "LOCAL-OPENVPN", Why: "OpenVPN 2.x takes its control-channel key-exchange groups from the TLS library it is linked against, unless tls-groups overrides them, and derives the data-channel keys from that TLS session. Linked against OpenSSL 3.5 or later it offers X25519MLKEM768 first; with older OpenSSL it is classical. OpenVPN 2.7 also logs the negotiated group (\"key agreement: X25519MLKEM768\").",
		Fix:   "Install an OpenVPN build linked against OpenSSL >= 3.5 on both ends (Debian 13, Ubuntu 26.04, RHEL 9.7+/10, Homebrew); check with openvpn --version.",
		Notes: "Reads openvpn --version (which exits 1 even when it works), also from the usual sbin directories when openvpn is not on PATH. OpenVPN Connect and OpenVPN 3 clients are separate code and are not checked. A tls-groups line in a profile can still turn the hybrid off: see OVPN-TLS-GROUPS."},
	{ID: "LOCAL-OPENSSL", Why: "OpenSSL 3.5 added ML-KEM and the hybrid TLS groups.",
		Fix:   "OpenSSL 3.5 or later. macOS: brew install openssl@3, then run it by its full path or put its bin directory before /usr/bin in PATH (the system openssl is LibreSSL).",
		Notes: "Describes the openssl command found first on PATH, not the TLS library other programs use. LibreSSL is a warning below 4.3 and informational from 4.3: the release notes of 4.3.2 (the first stable 4.3 release) list a TLS key share for X25519MLKEM768 and 4.4 makes libtls prefer it; this check does not exercise either."},
	{ID: "LOCAL-GO", Why: "Go 1.24 made X25519MLKEM768 the default TLS group.", Fix: "Go 1.24 or later."},
	{ID: "LOCAL-TAILSCALE", Why: "See TS-PROTOCOL.", Fix: "Tailscale 1.106.3 or later (1.106.0 to 1.106.2 were test releases).",
		Notes: "On macOS the client is looked up on PATH first and then inside the app bundle (/Applications/Tailscale.app/Contents/MacOS/Tailscale)."},
	{ID: "LOCAL-WG", Why: "WireGuard tooling present on this host.", Fix: "Install wireguard-tools if you use WireGuard."},
	{ID: "LOCAL-ROSENPASS", Why: "Rosenpass present on this host.", Fix: "Install Rosenpass for PSK rotation."},
	{ID: "SSH-CLIENT-KEX-SUPPORT", Why: "Whether the local ssh build can speak a PQ KEX at all.",
		Fix:   "Upgrade OpenSSH: 9.0 made sntrup761x25519 the default, 9.9 added mlkem768x25519 and 10.0 made it the first default. macOS ships its own OpenSSH that cannot be upgraded separately: update macOS, or install one with Homebrew (brew install openssh) and put its bin directory before /usr/bin in PATH (check with: which -a ssh).",
		Notes: "Read from ssh -Q kex of the first ssh on PATH. A name that contains mlkem or sntrup counts. The list says what the build can do, not what it prefers (see SSH-CLIENT-KEX-PREFERRED)."},
	{ID: "SSH-CLIENT-KEX-PREFERRED", Why: "Whether the effective KexAlgorithms list of the local ssh puts a PQ hybrid first. ssh offers its list in order and the server takes the first method it also supports, so a classical method ahead of the hybrid gives classical key exchange with servers that support both.",
		Fix: "Put a hybrid first in the KexAlgorithms line that applies to the host:\n    KexAlgorithms mlkem768x25519-sha256,<the methods you already list>\n" +
			"To keep the build's default list and only move the hybrid to the front, use the ^ form:\n    KexAlgorithms ^mlkem768x25519-sha256\n" +
			"ssh uses the first KexAlgorithms value it finds, so edit the existing line instead of adding another one below it.\n" +
			"Find the line: grep -n -i kexalgorithms ~/.ssh/config /etc/ssh/ssh_config /etc/ssh/ssh_config.d/* /etc/ssh/crypto.conf 2>/dev/null\n" +
			"macOS: /etc/ssh/ssh_config.d/100-macos.conf includes /etc/ssh/crypto.conf, whose KexAlgorithms ^ line puts a classical method first; put KexAlgorithms ^mlkem768x25519-sha256 at the top of ~/.ssh/config, which ssh reads first.\n" +
			"Check the result: ssh -G <host> | grep -i '^kexalgorithms'",
		Notes: "Read from ssh -G <host>, which prints the effective list after ~/.ssh/config and the system configuration. It shows the client's preference only: against a server without a hybrid the exchange is still classical (check the server with pqprobe ssh <host>). " +
			"Without --ssh-host the placeholder host pqprobe.invalid is used, so Host blocks written for real hosts do not apply. OpenSSH 10.1 and later also print a warning at connect time when the negotiated exchange is not post-quantum. A missing kexalgorithms line in the output gives unknown, never a failure."},
	{ID: "SSH-CLIENT-KEYTYPE-PQ", Why: "Whether the local ssh build supports a PQ host/user key type.", Fix: "OpenSSH 10.6+ for ssh-mldsa44-ed25519."},
	{ID: "SSH-BANNER", Why: "The server's identification string; used to map versions to PQ capability.", Fix: "None."},
}

// Lookup finds an entry by ID, case-insensitively.
func Lookup(id string) (Entry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return Entry{}, false
}

// IDs returns all known IDs, sorted.
func IDs() []string {
	out := make([]string, 0, len(catalog))
	for _, e := range catalog {
		out = append(out, e.ID)
	}
	sort.Strings(out)
	return out
}

// Render formats an entry for the terminal.
func Render(e Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nWhy it matters\n  %s\n\nFix\n", e.ID, e.Why)
	for _, l := range strings.Split(e.Fix, "\n") {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	if e.Notes != "" {
		fmt.Fprintf(&b, "\nLimits\n  %s\n", e.Notes)
	}
	return b.String()
}
