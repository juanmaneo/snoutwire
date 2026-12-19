#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: 2026 Snoutwire contributors
# A local report only: no upload, RPC credentials, secret reads or public probes.
set -eu
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || {
    echo "usage: sh contrib/field-check.sh PEER_TUNNEL_IPV4 [TUN_INTERFACE]" >&2
    exit 2
}
peer=$1
interface=${2:-snout0}
case "$peer" in
    ''|*[!0-9.]*|-*) echo "peer must be a numeric tunnel IPv4 address" >&2; exit 2 ;;
esac
case "$interface" in
    ''|*[!a-zA-Z0-9_.-]*|-*) echo "invalid TUN interface name" >&2; exit 2 ;;
esac
[ "${#interface}" -le 15 ] || { echo "interface name is too long" >&2; exit 2; }
for tool in ip ping uname; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done
printf '%s\n' 'Snoutwire local field report (contains interface/address metadata; review before sharing)'
"${SNOUT_BIN:-snout}" --version
uname -sr
ip -details link show dev "$interface"
ip -4 address show dev "$interface"
# Both route lookup and traffic are forced onto the selected TUN. A typo must
# not turn this diagnostic into a probe through the physical default route.
ip -4 route get "$peer" oif "$interface"
printf '%s\n' 'Checking full-MTU IPv4 traffic in this direction; repeat on the other PC.'
ping -4 -n -I "$interface" -M do -s 1472 -c 5 -W 2 -w 12 "$peer"
printf '%s\n' 'PASS: full-size IPv4 ICMP completed through the selected interface.'
printf '%s\n' 'This does not certify throughput, relay use, arbitrary NAT traversal or application discovery.'
