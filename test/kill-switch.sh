#!/bin/sh
# Usage: test/kill-switch.sh IMAGE
# Checks who can get out with no tunnel, and that traffic into a tun device passes.
set -u
image=${1:?usage: $0 IMAGE}
# A LAN that overlaps the connected Docker network must still load.
docker run --rm --cap-add=NET_ADMIN -e LAN=172.16.0.0/12 "$image" true ||
  { echo "FAIL: overlapping LAN did not load"; exit 1; }
echo "ok: overlapping LAN loads"
docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun "$image" sh -c '
  url=https://ifconfig.co/ip
  get="curl -s -m 8 -o /dev/null $url"
  dropped() { nft list chain inet killswitch output | awk "/counter packets/ {print \$3}"; }
  [ "$(id -g)" = 900 ] || { echo "FAIL: command not in the VPN group"; exit 1; }
  $get || { echo "FAIL: VPN group blocked"; exit 1; }
  echo "ok: VPN group allowed"
  if su nobody -s /bin/sh -c "$get"; then echo "FAIL: non-root got out"; exit 1; fi
  echo "ok: non-root blocked"
  if su-exec 0:0 $get; then echo "FAIL: other root got out"; exit 1; fi
  echo "ok: other root blocked"
  ip tuntap add dev tun0 mode tun && ip addr add 10.200.0.2/24 dev tun0 && ip link set tun0 up || exit 1
  before=$(dropped)
  su nobody -s /bin/sh -c "curl -s -m 3 http://10.200.0.1/" 
  [ "$(dropped)" = "$before" ] || { echo "FAIL: tunnel traffic dropped"; exit 1; }
  echo "ok: non-root tunnel traffic passes"'
