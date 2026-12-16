#!/bin/sh
# Kill switch for this network namespace, loaded before the VPN starts.
# Containers joined with network_mode: service:vpn are covered too.
#
# Allowed out: loopback, the tunnel, directly connected networks, LAN, and root
# (openxvpn and openvpn). Everything else is dropped, so joined containers must
# run their processes as a non-root user.
set -eu

nets="${LAN:-192.168.0.0/16} $(ip -4 route show scope link | awk '{print $1}')"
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
		meta skuid 0 accept
		ip daddr { $allow } accept
		counter
	}
}
RULES

exec "$@"
