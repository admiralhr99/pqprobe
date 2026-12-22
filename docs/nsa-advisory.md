[README](../README.md) · [Documentation](../README.md#documentation)

# NSA advisory of 2026-12-02 (advisory checks)

On 2026-12-02 the NSA published "Immediate Actions to Push Toward Post-Quantum". The PDF excerpts list it as PP-26-4956, version 1.0, December 2026; neither the press release nor the Cloud Security Alliance (CSA) research note gives that number. The advisory is addressed to owners, operators and vendors of National Security Systems, and the CSA note says it does not bind commercial or cloud organizations. The press release lists: inventory crypto dependencies, prioritize quantum-resistant firmware signatures and hardware roots of trust, specify CNSA 2.0 in acquisitions, plan the replacement of fielded equipment, ensure crypto-agility, and track and report quantum-vulnerable systems. Per the CSA note, the inventory step flags anything not approved in CNSA 2.0 or 1.0, which it reads as covering elliptic curves other than P-384 and P-521 for ECDH and ECDSA, and EdDSA.

The CSA note reports Filippo Valsorda reading that exclusion as a hint that P-256, X25519 and Ed25519 may be weaker. The note treats this as a hypothesis, NSA has not confirmed it, and per the note the wording also fits existing National Security System policy (CNSA 1.0 already limited elliptic curves to P-384). Separately, ONCD, NSA and CISA issued a joint statement: frontier models from U.S. companies can solve some previously unsolved math problems, and after consulting the companies the agencies assess no immediate or widespread threat to the cryptography in use; they urge upgrading soon.

**How much was read:** the PDF itself could not be retrieved when this was written (a site error, then unreadable bytes). The inventory action and a TLS 1.3 action that mentions ML-KEM-1024 and says to leave no non-PQC defaults in place were read as search-engine excerpts of the PDF; the CSA note never names ML-KEM-1024, the excerpts did. The press release, the joint statement and the CSA note were read only in summarized form, not as full text. The rest of the advisory was not read.

pqprobe therefore reports **advisory-only** results (`pass` or `info`, never `warn` or `fail` under the default policy, and they never change the posture):

- `TLS-NSA-LIST`: `pass` when `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024) is accepted, otherwise `info` that the accepted hybrids contain a 256-bit curve part; `unknown` when that group was not probed (profile `quick`). Pure `MLKEM1024` does not count as that hybrid.
- `SSH-KEX-NSA-LIST`: the same for `mlkem1024nistp384-sha384`. It is not in every build: the OpenSSH 10.5p1 on the Mac used for testing lists `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` but not this method, and OpenSSH's own PQ page names only `mlkem768x25519-sha256` and `sntrup761x25519-sha512`.
- `WG-CURVE25519`: a PSK keeps recorded traffic confidential while it stays secret; it does not make the handshake's authentication post-quantum, and WireGuard cannot move off Curve25519.
- `TLS-CERT`: the leaf-key note says 256-bit-curve and EdDSA keys are named in the same advisory; this is migration lead time, not harvest-now-decrypt-later.

A hybrid such as `X25519MLKEM768` stays secure as long as either of its two parts holds.

The advisory's actions reach well past what a network scanner sees: firmware signatures, hardware roots of trust, acquisition, and the cryptography inside applications and devices. Running pqprobe over a network is one input to the inventory step, not the inventory itself.

`--policy default` (the default) changes nothing. With `--policy cnsa`, an `info` result with a non-empty fix among `TLS-NSA-LIST`, `TLS-P384`, `SSH-KEX-NSA-LIST`, `WG-CURVE25519`, `TLS-CERT` and `TLS-CERT-CHAIN` becomes `warn`, and when at least one result was converted a `pq` posture is capped at `partial`; `classical` and `unknown` are never touched and nothing is raised. This is a policy choice ("stay inside P-384/P-521 + ML-KEM-1024"), not a claim that a 256-bit-curve hybrid is broken.

```
pqprobe --policy cnsa --fail-on partial scan example.com:443   # exit 2 for a hybrid with a 256-bit curve part
```

For a pass/fail gate on CNSA 2.0 itself (ML-KEM-1024, and ML-DSA-87 or the CNSA 1.0 keys during the transition) use `--require cnsa2` ([tls.md](tls.md#--require-hybridpq-onlycnsa2), [ssh.md](ssh.md)).
