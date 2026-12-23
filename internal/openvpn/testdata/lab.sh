#!/usr/bin/env bash
# lab.sh DIR [LIBDIR]: generate a test PKI and keys in DIR and start six
# OpenVPN servers on 127.0.0.1 for TestLabServers: plain over UDP 11194 and
# TCP 11294, tls-auth 11195, tls-crypt over UDP 11196 and TCP 11296, and
# tls-crypt-v2 11197. LIBDIR, when given, is put on LD_LIBRARY_PATH (an
# OpenSSL 3.5+ build gives X25519MLKEM768). Needs root for the tun devices;
# uses sudo when not root. lab.sh stop stops the servers.
set -euo pipefail
SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
if [ "${1:-}" = stop ]; then $SUDO pkill -f 'openvpn --cd .* --config .*/pqlab-' || true; exit 0; fi
dir=$1 lib=${2:-}
mkdir -p "$dir" && cd "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=lab-ca -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=lab-server -keyout server.key -out server.csr 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > srv.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile srv.ext -out server.crt 2>/dev/null
openvpn --genkey tls-crypt tc.key
openvpn --genkey secret ta.key
openvpn --genkey tls-crypt-v2-server v2srv.key
openvpn --genkey tls-crypt-v2-client v2cli.key --tls-crypt-v2 v2srv.key
chmod 644 ./*.key
i=0
for spec in plain:udp4:11194: plaintcp:tcp4-server:11294: auth:udp4:11195:"tls-auth ta.key 0" \
            crypt:udp4:11196:"tls-crypt tc.key" v2:udp4:11197:"tls-crypt-v2 v2srv.key" crypttcp:tcp4-server:11296:"tls-crypt tc.key"; do
  IFS=: read -r name proto port extra <<<"$spec"; i=$((i+1))
  cat > "pqlab-$name.conf" <<CONF
mode server
tls-server
dev tun
topology subnet
ifconfig 10.9$i.0.1 255.255.255.0
ifconfig-pool 10.9$i.0.10 10.9$i.0.200
local 127.0.0.1
ca $dir/ca.crt
cert $dir/server.crt
key $dir/server.key
dh none
verb 3
hand-window 15
port $port
proto $proto
$extra
CONF
  $SUDO env LD_LIBRARY_PATH="$lib" nohup openvpn --cd "$dir" --config "$dir/pqlab-$name.conf" > "$name.log" 2>&1 &
done
for _ in $(seq 1 50); do
  [ "$(grep -l 'Initialization Sequence Completed' ./*.log 2>/dev/null | wc -l)" -ge 6 ] && exit 0
  sleep 0.2
done
echo "not every server started:" >&2; tail -n 3 ./*.log >&2; exit 1
