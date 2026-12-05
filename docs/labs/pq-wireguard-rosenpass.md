# Lab: post-quantum WireGuard with a pre-shared key and Rosenpass

Goal: a WireGuard server and clients where recorded traffic stays safe against a future quantum attacker.
Everything below uses placeholders (`<SERVER_IP>`, `<IFACE>`). No real addresses or keys.

## What is and is not post-quantum

| Layer | Status |
|---|---|
| WireGuard handshake | Curve25519 only. Not PQ. |
| Static 256-bit PSK (`wg genpsk`) | PQ-resistant **if the PSK stays secret** and was never copied over a channel a quantum attacker could record. Never rotates, so no post-quantum forward secrecy; `pqprobe` rates it `partial`. |
| Rosenpass | Post-quantum key exchange ([rosenpass.eu](https://rosenpass.eu) names Classic McEliece and Kyber); feeds WireGuard a fresh PSK, about every 2 minutes per NetBird's integration and within a couple of minutes in this lab. Authenticated with PQ keys. |
| iOS / Android WireGuard apps | Can use a static PSK; cannot run Rosenpass. |

Plan: PSK on every peer (baseline, works everywhere) plus Rosenpass where a daemon can run (Linux, macOS CLI).

NetBird runs Rosenpass inside its own agent (`netbird up --enable-rosenpass`, [PR #1153](https://github.com/netbirdio/netbird/pull/1153)). Per that PR it is permissive: if either peer lacks support, has it disabled or is older, that connection falls back to plain WireGuard with no PSK, and the PSK is negotiated about every two minutes. `pqprobe wireguard live` shows such an interface like any other (PSK set per peer, and with `--watch` whether it changes); a peer that fell back shows as no PSK. Not tested here: no NetBird node was available.

## Server (Linux)

1. Install `wireguard-tools`; download the Rosenpass release binary (verify the sha256 against the GitHub release API digest) or `cargo install rosenpass --locked`.
2. WireGuard keys and one PSK per peer:
   ```
   umask 077
   wg genkey | tee server.key | wg pubkey > server.pub
   wg genpsk > psk-<peer>
   ```
3. `/etc/wireguard/<IFACE>.conf` (mode 600):
   ```
   [Interface]
   Address = 10.77.0.1/24
   ListenPort = 51871
   PrivateKey = <SERVER_PRIVATE_KEY>
   PostUp   = iptables -I INPUT -p udp --dport 51871 -j ACCEPT; iptables -I INPUT -p udp --dport 9999 -j ACCEPT; iptables -I INPUT -i %i -p icmp -j ACCEPT; iptables -I FORWARD -i %i -j ACCEPT; iptables -I FORWARD -o %i -j ACCEPT
   PostDown = iptables -D INPUT -p udp --dport 51871 -j ACCEPT; iptables -D INPUT -p udp --dport 9999 -j ACCEPT; iptables -D INPUT -i %i -p icmp -j ACCEPT; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT

   [Peer]
   # laptop
   PublicKey = <LAPTOP_PUBLIC_KEY>
   PresharedKey = <PSK_LAPTOP>
   AllowedIPs = 10.77.0.2/32
   ```
4. Rosenpass keys (public keys are about 524 KB, secret keys about 13.5 KB; that is normal for Classic McEliece):
   ```
   rosenpass gen-keys --secret-key server.rosenpass-secret --public-key server.rosenpass-public
   ```
   Exchange the **public** files with each Rosenpass peer out of band.
5. Daemon (`/etc/systemd/system/rosenpass-<IFACE>.service`, `Restart=on-failure`):
   ```
   rosenpass exchange public-key server.rosenpass-public secret-key server.rosenpass-secret \
     listen 0.0.0.0:9999 verbose \
     peer public-key laptop.rosenpass-public wireguard <IFACE> <LAPTOP_WG_PUBLIC_KEY>
   ```
   Rosenpass listens on UDP 9999 by default.

## Client (Linux or macOS)

`wg-quick` config with `PresharedKey = <PSK_LAPTOP>` (same value as the server) and `AllowedIPs = 10.77.0.0/24` (or `0.0.0.0/0, ::/0` for a full tunnel, plus `DNS =`). Then:

```
rosenpass exchange public-key laptop.rosenpass-public secret-key laptop.rosenpass-secret verbose \
  peer public-key server.rosenpass-public endpoint <SERVER_IP>:9999 \
  wireguard <IFACE> <SERVER_WG_PUBLIC_KEY>
```

The positional order after `wireguard` is **interface, then the peer's WireGuard public key**.
macOS: the prebuilt darwin release binary was linked against a `/nix/store` libsodium and failed with a `dyld` error; `cargo install rosenpass --locked` works. The interface name is the `wg-quick` config name.

## Verify it is really post-quantum

Do not trust the process list. Compare the PSK **column** on both ends (not the whole output; each end lists a different peer public key):

```
wg show <IFACE> preshared-keys | awk '{print $2}' | sha256sum
```

- Equal hashes on server and client, and the hash **changes** after a couple of minutes: Rosenpass is injecting rotating PSKs.
- Hash equals the hash of the static PSK from the config: only the static PSK is active.

`pqprobe` automates this without ever printing a PSK:

```
sudo pqprobe wireguard live <IFACE> --watch 150s
pqprobe wireguard conf /etc/wireguard/<IFACE>.conf
```

`wireguard live` rates the interface `pq` only when every PSK rotated during the watch and a `rosenpass` process (or NetBird agent) runs on the host and is not shown to feed other interfaces (it reads the interface from the daemon's `wireguard <dev> <peer>` arguments); a static PSK, or rotation from an unknown source, is `partial`. `wireguard conf` can only see the static PSK in the file, so its best rating is `partial`.

Do not use `ping` as the test: many hardened servers set `net.ipv4.icmp_echo_ignore_all=1`. Check the egress IP (`curl https://ifconfig.me` through the tunnel) and the PSK hashes instead.

## Pitfalls hit during the build

- **INPUT and FORWARD policy DROP (Docker hosts):** use `iptables -I` (insert), not `-A`, and open both the WireGuard port and UDP 9999. Without the FORWARD rules the handshake succeeds but nothing routes.
- **NAT:** full tunnel needs a masquerade rule on the egress interface; check it already exists before adding another.
- **Do not enable `wg-quick@` at boot** on a host managed by `netfilter-persistent` or another firewall restorer until the PostUp rules are persistent and the interplay is tested.
- **Do not reuse a PSK across peers.** `pqprobe` warns (`WG-PSK-REUSE`).
- **Config permissions:** keys live in the file; keep it `600` (`WG-CONF-PERMS`).
- **Long shell commands:** some command runners cut at roughly two minutes; wait for a Rosenpass rotation in a separate call, not with a single long `sleep`.

## Teardown

Stop the Rosenpass unit, `wg-quick down <IFACE>`, remove the config, key files and unit, and remove the firewall rules (PostDown does this on a clean `down`). Leave the packages installed if other WireGuard interfaces exist on the host.

## Status of this lab

- Linux server to Linux client: handshake, forwarding, Rosenpass PSK injection and rotation verified by matching PSK hashes on both ends over time.
- macOS and iOS clients: configs generated; the macOS Rosenpass hook was not run end to end by the author at the time of writing (it needs `sudo` and a Homebrew install). Treat as untested.
- DPI: direct WireGuard is easy to fingerprint and is blocked on some national networks; this lab does not address censorship resistance. Obfuscated WireGuard variants have no PQ mode, so a PQ-capable carrier (for example a PQ-secured proxy transport carrying WireGuard) is a separate design.
