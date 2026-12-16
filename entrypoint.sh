#!/bin/sh
# Kill switch for this network namespace, loaded before the VPN starts.
# Containers joined with network_mode: service:vpn are covered too.
#
# Allowed out: loopback, the tunnel, directly connected networks, LAN, DNS from
# root, and group VPN_GID, which openxvpn and the openvpn it starts run under.
# Everything else is dropped. This guards against leaks, not against a hostile
# process: anything allowed to setgid can join VPN_GID.
#
# Root DNS is needed because Docker's resolver (127.0.0.11) forwards to
# non-local upstream servers from inside this namespace, as root.
set -eu

VPN_GID=900

routes=$(ip -4 route show scope link)
nets="${LAN:-192.168.0.0/16} $(printf '%s\n' "$routes" | awk '$1 ~ /^[0-9]+\./ {print $1}')"
# One rule per network: a set would reject duplicate or overlapping prefixes.
lan_rules=$(for net in $nets; do echo "ip daddr $net accept"; done)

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
		$lan_rules
		counter
	}
}
RULES

exec su-exec "0:$VPN_GID" "$@"
