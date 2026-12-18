#!/bin/sh
# Usage: test/kill-switch.sh IMAGE
# Checks who can get out with no tunnel, and that traffic into a tun device passes.
set -u
image=${1:?usage: $0 IMAGE}
# A missing image would look like "fails closed" below.
docker image inspect "$image" >/dev/null || { echo "FAIL: no image $image"; exit 1; }
# Without NET_ADMIN the rules cannot load, so nothing may run.
if docker run --rm "$image" true 2>/dev/null; then
  echo "FAIL: started without the rules"; exit 1
fi
echo "ok: fails closed without NET_ADMIN"
# IPv6 connected networks get accept rules too.
net=killswitch-test-$$
docker network create --ipv6 "$net" >/dev/null || exit 1
docker run --rm --cap-add=NET_ADMIN --network "$net" "$image" nft list chain inet killswitch output | grep -q "ip6 daddr"
rc=$?
docker network rm "$net" >/dev/null
[ $rc = 0 ] || { echo "FAIL: no IPv6 network rule"; exit 1; }
echo "ok: IPv6 networks allowed"
# A LAN that overlaps the connected Docker network must still load.
docker run --rm --cap-add=NET_ADMIN -e LAN=172.16.0.0/12 "$image" true ||
  { echo "FAIL: overlapping LAN did not load"; exit 1; }
echo "ok: overlapping LAN loads"
docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun "$image" sh -c '
  url=https://ifconfig.co/ip
  get="curl -s -m 8 -o /dev/null $url"
  dropped() { nft list chain inet killswitch output | awk "/counter packets/ {print \$3}"; }
  [ "$(id -g)" = 900 ] || { echo "FAIL: command not in the VPN group"; exit 1; }
  # A failure is the kill switch only if the drop counter moved: a timeout (rc 28)
  # can also be a slow or unreachable site.
  before=$(dropped)
  $get --retry 2 || {
    rc=$?
    if [ "$(dropped)" != "$before" ]; then echo "FAIL: VPN group packets were dropped (curl rc $rc)"
    else echo "FAIL: $url unreachable, kill switch not involved (curl rc $rc)"; fi
    exit 1; }
  echo "ok: VPN group allowed"
  # Pin the address so the blocked checks drop the HTTPS request itself, not a DNS lookup.
  ip=; n=0
  while [ -z "$ip" ] && [ $n -lt 3 ]; do
    ip=$(getent ahostsv4 ifconfig.co | awk "{print \$1; exit}")
    n=$((n + 1))
    [ -n "$ip" ] || sleep 1
  done
  [ -n "$ip" ] || { echo "FAIL: cannot resolve ifconfig.co"; exit 1; }
  pinned="curl -s -m 8 -o /dev/null --resolve ifconfig.co:443:$ip $url"
  # A timeout alone could be a slow site, so also require that packets were dropped.
  before=$(dropped)
  if su nobody -s /bin/sh -c "$pinned"; then echo "FAIL: non-root got out"; exit 1; fi
  [ "$(dropped)" != "$before" ] || { echo "FAIL: non-root request was not dropped"; exit 1; }
  echo "ok: non-root blocked"
  before=$(dropped)
  if su-exec 0:0 $pinned; then echo "FAIL: other root got out"; exit 1; fi
  [ "$(dropped)" != "$before" ] || { echo "FAIL: other root request was not dropped"; exit 1; }
  echo "ok: other root blocked"
  ip tuntap add dev tun0 mode tun && ip addr add 10.200.0.2/24 dev tun0 && ip link set tun0 up || exit 1
  before=$(dropped)
  su nobody -s /bin/sh -c "curl -s -m 3 http://10.200.0.1/" 
  [ "$(dropped)" = "$before" ] || { echo "FAIL: tunnel traffic dropped"; exit 1; }
  echo "ok: non-root tunnel traffic passes"'
