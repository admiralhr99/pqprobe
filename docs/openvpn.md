[README](../README.md) · [Documentation](../README.md#documentation)

# OpenVPN

OpenVPN 2.x runs a TLS session inside its own control-channel packets. That session decides the post-quantum standing of the whole tunnel: its key-exchange group comes from the TLS library OpenVPN is linked against, and the data-channel keys are derived from it. Linked against **OpenSSL 3.5 or later**, OpenVPN offers `X25519MLKEM768` first with no configuration; with older OpenSSL it is classical. A `tls-groups` line can still turn the hybrid off (a list without a post-quantum group) or demote it (a list that puts a classical group first). OpenVPN 2.7 logs the group it negotiated (`key agreement: X25519MLKEM768`).

pqprobe checks OpenVPN three ways.

## This machine: `pqprobe local`

`LOCAL-OPENVPN` reads `openvpn --version` (also from `/opt/homebrew/sbin`, `/usr/local/sbin` and `/usr/sbin` when `openvpn` is not on `PATH`) and rates the TLS library it names: OpenSSL 3.5+ passes, older OpenSSL fails, mbed TLS warns. OpenVPN Connect and OpenVPN 3 clients are separate code and are not checked.

## Configuration files: `pqprobe openvpn <file>...`

Client profiles (`.ovpn`) and server configurations, inline `<tag>` blocks and referenced files alike. Key material is never printed.

| ID | Reads |
|---|---|
| `OVPN-TLS-GROUPS` | `tls-groups` in OpenSSL syntax (`:` and `/`, `?`, `*` and `-` prefixes, `DEFAULT`): **pass** when a post-quantum group comes first, **warn** when it comes after a classical one, **fail** when none is listed (or it is removed from `DEFAULT`), **info** when the option is absent and the library decides |
| `OVPN-TLS-VERSION` | `tls-version-max` below 1.3 **fails** (no TLS 1.3, no hybrid); `tls-version-min 1.3` passes; 1.0 or 1.1 warns |
| `OVPN-TLS-WRAP` | `tls-crypt-v2`, `tls-crypt` or `tls-auth`, and what each protects (below) |
| `OVPN-DATA-CIPHERS` | `data-ciphers`, `cipher`, `data-ciphers-fallback` and `auth`: `cipher none` and `auth none` fail; Blowfish, 3DES, CAST5 and other 64-bit block ciphers, and `auth SHA1`/`MD5`, warn |
| `OVPN-CERT` | the keys of `cert`, `ca` and `extra-certs` (weak keys and SHA-1 signatures warn) |
| `OVPN-CONF-PERMS` | a file with inline keys must not be readable by group or others |
| `OVPN-SECRET` | static-key mode (`secret`): no TLS and no forward secrecy |

The posture of a file is **pq** when it asks for a post-quantum group first, **classical** when it rules one out (classical `tls-groups`, or `tls-version-max 1.2`), and **unknown** when it leaves the group to the library, because then the answer depends on both ends' OpenSSL: `pqprobe local` and `--live` settle it. A classical file behind `tls-crypt` or `tls-crypt-v2` is **partial**, the same reading as a static WireGuard PSK: the pre-shared key hides the classical key exchange from a recording attacker, but only while it stays secret, and with no post-quantum forward secrecy. `tls-auth` only authenticates packets, so it changes nothing. A `tls-crypt` key is in every client profile; `tls-crypt-v2` gives each client its own.

## The server: `pqprobe openvpn --live <profile>` and `openvpn://`

`--live` probes each `remote` of a client profile (up to four). pqprobe opens OpenVPN control channels itself, with the profile's `tls-auth`, `tls-crypt` or `tls-crypt-v2` key (key direction and `auth` digest included), carries the TLS probes of `pqprobe tls` inside them, and verifies the chain against the profile's `ca`. Each probe is a new OpenVPN session that stops at the TLS handshake: no client certificate is presented, nothing authenticates, and no tunnel comes up. The report is a TLS report with `starttls=openvpn`, preceded by `OVPN-SESSION`, which says how many sessions the server answered.

A server without `tls-auth` or `tls-crypt` answers anyone, so it can also be scanned directly: `pqprobe scan openvpn://vpn.example.com` (UDP 1194), `openvpn+tcp://vpn.example.com:443`, or `host:1194` (the port decides). A server with `tls-auth` or `tls-crypt` drops packets without its key; pqprobe then reports `OVPN-SESSION` unknown after six seconds and stops trying that target.

What to expect from a live report:

- **Accepted is certain, refused is not.** OpenVPN does not forward the TLS alert of a refused handshake: it logs `TLS Error` and the session goes silent, without even acknowledging the message that failed. pqprobe ends such a probe five seconds after the server stops answering and reports it **unknown** ("no TLS reply"), never as refused. Groups, versions and suites the server accepted are shown as for any TLS server.
- **TLS 1.2 with a client certificate.** An OpenVPN server asks for a client certificate. In TLS 1.3 the server's Finished arrives before that matters, so key-exchange results stand. In TLS 1.2 the server aborts after the request; pqprobe counts TLS 1.2 (and a static-RSA or 3DES suite) as accepted when the server selected it before asking (evidence `server_hello`).
- **Private PKI.** The certificate results describe the VPN's own CA. Browser root-program dates (`TLS-CHAIN-P256-CA`) do not bind it; NIST IR 8547's deprecation of classical signatures after 2030 does.
- **Server logs.** Every probe is a failed client in the server's log once its `hand-window` expires (`TLS key negotiation failed to occur`).
- The control endpoint check of `pqprobe tls` is not applied: OpenVPN packets do not take the path a TLS-intercepting middlebox rewrites.
- UDP cannot go through `--socks5`; use `openvpn+tcp://` for a server that listens on TCP.

## Checked against

OpenVPN 2.6.19 (Ubuntu 24.04) on loopback in all six control-channel modes (plain, `tls-auth`, `tls-crypt` and `tls-crypt-v2` over UDP; plain and `tls-crypt` over TCP): linked against OpenSSL 3.0.13 it negotiates `X25519`, and the same binary run against OpenSSL 3.5.4 negotiates `X25519MLKEM768` in every mode. CI runs all six modes on every push with Ubuntu 26.04's OpenVPN 2.7.0 (OpenSSL 3.5), which negotiates `X25519MLKEM768` in each ([development.md](development.md)); `internal/openvpn/testdata/lab.sh` sets it up.
