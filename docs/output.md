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
| `json` | One document: `tool`, `version`, `generated`, `reports[]`, `summary` (with `require` counts when a gate is set) |
| `jsonl` | One JSON object per line, one per report: `tool`, `version` and `generated` next to the report's own fields |
| `csv` | One row per result, 19 columns (`auth` follows `posture`), the report's facts repeated on every row. A cell gets a leading `'` when its first character that is not white space is a formula character (`=`, `+`, `-`, `@`, or their fullwidth forms), because some importers trim leading spaces, and when it starts with a tab, CR or LF |
| `html` | **One self-contained file**: inline CSS, no JavaScript, no external resources, a CSP of `default-src 'none'; style-src 'unsafe-inline'`, light and dark, print styles. A split bar, an index and one card per target with the score meters and the result table |
| `cbom` | A CycloneDX 1.6 cryptographic bill of materials (JSON). One `protocol` asset per report (`tls`, `ssh`; WireGuard, Tailscale and local version checks are `other`, the schema's enum has no type for them) with the TLS version when TLS 1.3 completed, and one `algorithm` asset per key exchange the report **observed working** (a passing group or exchange, or the group a default client negotiated), linked from the protocol's `cryptoRefArray`. Algorithms carry the CycloneDX primitive (`kem`, `key-agree`), the NIST quantum security level where it is defined (ML-KEM-512/768/1024: 1/3/5, classical curves: 0; omitted for hybrids' unrated parts such as sntrup761) and the OID for pure ML-KEM and the classical curves. pqprobe's own facts (posture, auth, mode, evidence, the check IDs behind each algorithm) are `pqprobe:*` properties. Groups that were refused or untested are not listed: a CBOM records what is in use, not what is missing. CI validates the output against the official CycloneDX 1.6 schema |

**Colour** (`--color auto|always|never`, default `auto`). Statuses are coloured by meaning: `PASS` green, `FAIL` red, `WARN` yellow, `INFO` cyan, `UNKN` magenta, and postures, the score grade and the summary counts follow the same scheme; raw errors and evidence lines are dimmed. `auto` colours only when the text report goes to a terminal: not with `-o`, not into a pipe, not when `NO_COLOR` is set to anything ([no-color.org](https://no-color.org)) or `TERM=dumb`; on Windows it turns on the console's escape-sequence mode first and stays plain where that fails. `always` colours wherever the text goes (for `less -R`), overriding `NO_COLOR`; `never` turns it off. Log lines on stderr follow the same rule. JSON, JSONL, CSV and HTML never carry escape sequences, and colour adds escape sequences to the text report without changing any other character of it.

`-o` writes through a temporary file in the same directory (mode 0600, created exclusively under a random name) and renames it, so a failed run never leaves a half-written report, and prints `wrote N report(s) to FILE` on stderr. A symlink at the destination is replaced, never written through. A run killed outright (SIGKILL) can leave a `.pqprobe-*` file of mode 0600 behind.
Text a scan reads from servers it does not control (banners, certificate names, error strings) is cleaned of control characters, bidirectional overrides, zero-width and separator characters at **one point** before any format is written, so no field can forge a result, header or summary line or smuggle a terminal escape sequence. The HTML report escapes every value by context with `html/template`; tests feed attribute-breaking, script and SVG payloads through every field and check that no element, event handler or link appears.
What a server can make pqprobe hold is bounded: 18 KiB per TLS record, 256 KiB per TLS handshake message, 1 MiB per SSH connection, 64 KiB of STARTTLS replies, 1 MiB per target-file line, 16 MiB of `known_hosts`, 32 addresses per name with `--all-ips`; every connection has a deadline, and retries follow only timeouts, resets and early closes.
