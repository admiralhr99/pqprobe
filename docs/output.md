[README](../README.md) · [Documentation](../README.md#documentation)

# Targets and output

**Targets.** `host[:port[:service]]`, `[v6]:port[:service]` or a URL (`https://`, `ssh://`, `smtp://`, `imap://`, `pop3://`, `ftp://`, `postgres://`, `rdp://`). `service` is `tls`, `ssh` or a STARTTLS protocol (`rdp` included). Without one the port decides: 22 is SSH; 25, 587, 143, 110, 21, 5432 and 3389 are their STARTTLS protocol; anything else is TLS. In `nmap -oX` input, `ms-wbt-server` is RDP.

- `-i FILE` reads one target per line, optionally followed by the server name to send as SNI (space, tab or comma separated; `#` starts a comment; `-` is stdin).
- `--nmap FILE` reads `nmap -oX` XML: every open TCP port whose service pqprobe can probe becomes a target; the ports it cannot probe are listed on stderr.
- `--all-ips` probes every address a name resolves to instead of the one the system picks.

**Formats** (`--format`, `-o FILE`; `--json` is an alias for `--format json`):

| Format | Notes |
|---|---|
| `text` | Terminal report, one block per target, a `summary:` line and, with `--require`, a `require:` line. Coloured on a terminal (see below) |
| `json` | One document: `tool`, `version`, `generated`, `reports[]`, `summary` (with `require` counts when a gate is set). A TLS report also has `tls`: the cipher suite of a completed handshake (`cipher_suite`, `cipher_suite_id`) and the served leaf certificate (`leaf`: subject, issuer, serial, validity, SHA-256 of the certificate and of its public key, key and signature algorithm, key size) |
| `jsonl` | One JSON object per line, one per report: `tool`, `version` and `generated` next to the report's own fields |
| `csv` | One row per result, 19 columns (`auth` follows `posture`), the report's facts repeated on every row. A cell gets a leading `'` when its first character that is not white space is a formula character (`=`, `+`, `-`, `@`, or their fullwidth forms), because some importers trim leading spaces, and when it starts with a tab, CR or LF |
| `html` | **One self-contained file**: inline CSS, no JavaScript, no external resources, a CSP of `default-src 'none'; style-src 'unsafe-inline'`, light and dark, print styles. A split bar, an index and one card per target with the score meters and the result table |
| `cbom` | A CycloneDX **1.7** cryptographic bill of materials (JSON); `--cbom-version 1.6` writes the 1.6 schema for older tools. Every report is a `protocol` asset (`tls`, `ssh`; WireGuard, Tailscale and local version checks are `other`, the enum has no type for them) with the TLS version when TLS 1.3 completed and 1.2 when only TLS 1.2 did. It links (`relatedCryptographicAssets`; `cryptoRefArray` in 1.6) one `algorithm` asset per algorithm the report **observed in use**: key exchanges (a passing group or exchange, or the group a default client negotiated), the TLS leaf certificate key and the issuer's signature algorithm on it, the SSH host-key signature algorithm a confirming exchange verified (including the pre-10.6 `@openssh.com` name), and the post-quantum signature of the TLS-MLDSA handshake (thorough profile). A TLS asset carries a cipher suite: the suite of the classical control handshake and, in 1.7, `tlsGroups` (the IANA names of the groups seen, such as `X25519MLKEM768`) and `tlsSignatureSchemes` (such as `mldsa65`). In 1.7 what the QUIC probe saw is a `quic` protocol asset of its own; 1.6 has no QUIC type, so it stays on the TLS asset. The served leaf is a `certificate` asset (subject, issuer, validity, format X.509; in 1.7 also the serial number and SHA-256 fingerprint) pointing to its signature algorithm and to a `related-crypto-material` public key (key size, key algorithm; in 1.7 the SHA-256 of the SubjectPublicKeyInfo). Algorithms carry the CycloneDX primitive (`kem`, `key-agree`, `signature`), the NIST quantum security level where it is defined (ML-KEM-512/768/1024: 1/3/5; ML-DSA-44/65/87: 2/3/5; SLH-DSA-128/192/256: 1/3/5; classical algorithms: 0; omitted for sntrup761 and the Kyber draft), an OID, and in 1.7 the `algorithmFamily` and `ellipticCurve` from the spec's lists (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `ECDH`, `ECDSA`, `EdDSA`, `RSASSA-PKCS1`, `RSASSA-PSS`; `nist/P-256`, `other/Curve25519`, `other/Ed25519`, ...). The lists have no family for hybrids, composites such as `ssh-mldsa44-ed25519`, sntrup761, the Kyber draft or a bare RSA key (it may sign with PKCS #1 v1.5 or PSS), so those have none. One algorithm seen by several checks (`mldsa65` and `ML-DSA-65`) is one asset, with every check in `pqprobe:checks`; pqprobe's own facts (posture, auth, mode, evidence) are `pqprobe:*` properties. Groups that were refused or untested, and host keys or certificates that were only advertised, are not listed: a CBOM records what is in use, not what is missing. CI validates 1.7 output against the official 1.7.2 schema, family and curve lists included, and 1.6 output against 1.6 |
| `sarif` | SARIF 2.1.0 for GitHub code scanning: one rule per check ID (described from `pqprobe explain`), one result per `fail` (error), `warn` (warning) and `unknown` (note) result, a stable fingerprint per target, check and subject. See [SARIF](#sarif) |


## SARIF

GitHub code scanning shows only results that point at a file in the repository, and pqprobe scans hosts. So each finding points at the file it came from: the line of the `-i` target file that lists the host, or the `wg-quick` config. `--sarif-file PATH` names a file for findings from targets given on the command line. A finding with neither still carries the target as a logical location, which other SARIF readers show, and pqprobe counts those on stderr. Keep the targets in a file in the repository:

```yaml
- run: pqprobe scan -i ops/pqprobe-targets.txt --format sarif -o pqprobe.sarif || true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: pqprobe.sarif
    category: pqprobe
```

The output validates against the OASIS SARIF 2.1.0 schema. Pass and info results are not findings and are left out; the run's exit code still follows `--fail-on` and `--require`.

**Colour** (`--color auto|always|never`, default `auto`). Statuses are coloured by meaning: `PASS` green, `FAIL` red, `WARN` yellow, `INFO` cyan, `UNKN` magenta, and postures, the score grade and the summary counts follow the same scheme; raw errors and evidence lines are dimmed. `auto` colours only when the text report goes to a terminal: not with `-o`, not into a pipe, not when `NO_COLOR` is set to anything ([no-color.org](https://no-color.org)) or `TERM=dumb`; on Windows it turns on the console's escape-sequence mode first and stays plain where that fails. `always` colours wherever the text goes (for `less -R`), overriding `NO_COLOR`; `never` turns it off. Log lines on stderr follow the same rule. JSON, JSONL, CSV and HTML never carry escape sequences, and colour adds escape sequences to the text report without changing any other character of it.

`-o` writes through a temporary file in the same directory (mode 0600, created exclusively under a random name) and renames it, so a failed run never leaves a half-written report, and prints `wrote N report(s) to FILE` on stderr. A symlink at the destination is replaced, never written through. A run killed outright (SIGKILL) can leave a `.pqprobe-*` file of mode 0600 behind.
Text a scan reads from servers it does not control (banners, certificate names, error strings) is cleaned of control characters, bidirectional overrides, zero-width and separator characters at **one point** before any format is written, so no field can forge a result, header or summary line or smuggle a terminal escape sequence. The HTML report escapes every value by context with `html/template`; tests feed attribute-breaking, script and SVG payloads through every field and check that no element, event handler or link appears.
What a server can make pqprobe hold is bounded: 18 KiB per TLS record, 256 KiB per TLS handshake message, 1 MiB per SSH connection, 64 KiB of STARTTLS replies, 1 MiB per target-file line, 16 MiB of `known_hosts`, 32 addresses per name with `--all-ips`; every connection has a deadline, and retries follow only timeouts, resets and early closes.
