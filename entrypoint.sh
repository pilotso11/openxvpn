#!/bin/sh
# Kill switch for this network namespace, loaded before the VPN starts.
# Containers joined with network_mode: service:vpn are covered too.
#
# Allowed out: loopback, the tunnel, directly connected networks, LAN, DNS from
# root (Docker's resolver), and group VPN_GID, which only openxvpn and the
# openvpn it starts run under. Everything else is dropped, whatever its user.
set -eu

VPN_GID=900

routes=$(ip -4 route show scope link)
nets="${LAN:-192.168.0.0/16} $(printf '%s\n' "$routes" | awk '$1 ~ /^[0-9]+\./ {print $1}')"
allow=$(echo $nets | tr ' ' ',')

# Fails closed: if the rules do not load, the VPN does not start.
nft -f - <<RULES
table inet killswitch
delete table inet killswitch
table inet killswitch {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "tun*" accept
		meta skgid $VPN_GID accept
		meta skuid 0 meta l4proto { tcp, udp } th dport 53 accept
		ip daddr { $allow } accept
		counter
	}
}
RULES

exec su-exec "0:$VPN_GID" "$@"
