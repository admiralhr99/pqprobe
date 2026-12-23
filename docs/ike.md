[README](../README.md) · [Documentation](../README.md#documentation)

# IKEv2 (IPsec VPNs)

Post-quantum IKEv2 adds ML-KEM as an **additional key exchange** next to the classical one (RFC 9370; the ML-KEM profile is draft-ietf-ipsecme-ikev2-mlkem, which assigns ML-KEM-512, -768 and -1024 the key-exchange method IDs 35, 36 and 37). The IKE_SA_INIT proposal carries a classical KE transform and an ADDKE transform; the responder's choice shows in its SA payload, and the ML-KEM bytes follow in IKE_INTERMEDIATE (RFC 9242). strongSwan 6.0 writes this as `x25519-ke1_mlkem768`. ML-KEM can also be the key exchange of IKE_SA_INIT itself, without a classical part.

`pqprobe ike <host[:port]>` (UDP 500 by default; 4500 adds the non-ESP marker of UDP encapsulation), `pqprobe scan ike://host` or `host:500`. Every probe is one IKE_SA_INIT request and its response, built like a normal initiator's (NAT detection, fragmentation and signature-hash notifies). Nothing goes further: no IKE_INTERMEDIATE, no IKE_AUTH, so nothing is authenticated or installed. A COOKIE is answered once, and an INVALID_KE_PAYLOAD is followed once with the group the responder asked for.

| ID | Probe and reading |
|---|---|
| `IKE-SA-INIT` | Classical proposals only (curve25519, ecp256/384/521, modp2048/3072/4096; AES-GCM, ChaCha20-Poly1305 or AES-CBC): does the responder answer, and what does it select |
| `IKE-KE-HYBRID` | Proposals that require ML-KEM in the first additional slot (ADDKE1): **pass** when selected, **fail** on NO_PROPOSAL_CHOSEN or when the responder drops the ADDKE transforms (no RFC 9370) |
| `IKE-KE-NEGOTIATED` | Hybrid proposals first, classical after, as a migrating initiator offers them: what it gets |
| `IKE-MODE` | hybrid-preferred, hybrid-required, classical-preferred, classical-only or pure-pq-required, from the probes above |
| `IKE-PURE-MLKEM` | Thorough profile: ML-KEM-768 or -1024 as the IKE_SA_INIT key exchange; **pass** needs a ciphertext of the size FIPS 203 defines |
| `IKE-INTERMEDIATE` | INTERMEDIATE_EXCHANGE_SUPPORTED announced (needed for the additional exchange) |
| `IKE-FRAGMENTATION` | IKEv2 fragmentation (RFC 7383) announced; a hybrid responder without it warns, since ML-KEM and certificate messages then depend on IP fragmentation |
| `IKE-PPK` | The responder answered USE_PPK (RFC 8784 post-quantum preshared keys); informational |
| `IKE-REQUIRE` | `--require hybrid`, `pq-only`, or `cnsa2` (ecp384 or ecp521 with ML-KEM-1024 as additional key exchange, from a proposal limited to AES-256-GCM and SHA-384/512) |

Posture: **pq** when an initiator offering ML-KEM first gets it (or only pure ML-KEM works), **partial** when ML-KEM works but the responder prefers classical, **classical** when it refuses ML-KEM. Evidence `sa_selected` means the responder chose the transform in its IKE_SA_INIT response; it is not a completed ML-KEM exchange, which pqprobe never runs. `auth` stays unknown: IKE_AUTH is not probed.

**Half-open limits.** Every answered IKE_SA_INIT leaves a half-open IKE SA on the responder until it times out, and responders cap those per address (strongSwan: 5, kept about 30 seconds). pqprobe therefore sends few requests: the mixed and classical offers, the hybrid-only offer only when the mixed one did not pick ML-KEM, the pure offer only in the thorough profile, and the CNSA 2.0 offer only when the mixed answer does not already meet it. A run that gets answers to some requests and silence on others says so in a note; wait half a minute and probe again.

Limits: a responder that puts ML-KEM in another slot (`ke2_` with something else in `ke1_`) does not match these proposals. An ML-KEM-1024 IKE_SA_INIT exceeds a 1500-byte MTU and cannot be fragmented by IKEv2, so `IKE-PURE-MLKEM` can be unknown on a real network. UDP cannot go through `--socks5`.

## Checked against

strongSwan 6.0.3 built with its `ml` plugin (and with `openssl` for the NIST curves) on loopback, ports 500 and 4500: `x25519-ke1_mlkem768` and `ecp384-ke1_mlkem1024` (hybrid-preferred, the INVALID_KE_PAYLOAD path, the CNSA 2.0 gate), a responder without elliptic-curve support (CNSA 2.0 refused), and Ubuntu's strongSwan 5.9.13, which has no ML-KEM (classical-only, no IKE_INTERMEDIATE). CI probes the runner's strongSwan (6.0.4 on Ubuntu 26.04) on every push, configured with `x25519-ke1_mlkem768` when it lists ML-KEM and with classical proposals otherwise; unit tests cover the rest with a scripted responder.
