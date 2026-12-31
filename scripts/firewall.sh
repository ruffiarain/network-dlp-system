#!/usr/bin/env bash
# Apply or remove the lab NAT and transparent-proxy rules.
#   sudo bash scripts/firewall.sh up|down|status
set -euo pipefail
IN_IF="${IN_IF:-ens33}"     # faces the client, 192.168.50.1
OUT_IF="${OUT_IF:-ens34}"   # faces the lab server, 192.168.60.1
IN_NET="${IN_NET:-192.168.50.0/24}"
PROXY_PORT="${PROXY_PORT:-8080}"
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }

rules() {  # $1 is -A or -D
  iptables -t nat "$1" POSTROUTING -s "$IN_NET" -o "$OUT_IF" -j MASQUERADE
  iptables -t nat "$1" PREROUTING -i "$IN_IF" -p tcp --dport 80 -j REDIRECT --to-ports "$PROXY_PORT"
  iptables -t nat "$1" PREROUTING -i "$IN_IF" -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT"
  iptables "$1" FORWARD -i "$IN_IF" -o "$OUT_IF" -j ACCEPT
  iptables "$1" FORWARD -i "$OUT_IF" -o "$IN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
}
# QUIC (HTTP/3) would bypass a TCP proxy, so it is dropped.
quic() { iptables "$1" FORWARD -i "$IN_IF" -p udp --dport 443 -j DROP; }

remove() {
  rules -D 2>/dev/null || true
  quic -D 2>/dev/null || true
  iptables -D FORWARD -j DLP_BLOCK 2>/dev/null || true
  iptables -F DLP_BLOCK 2>/dev/null || true
  iptables -X DLP_BLOCK 2>/dev/null || true
}

case "${1:-}" in
  up)
    remove
    sysctl -q -w net.ipv4.ip_forward=1
    rules -A
    quic -I
    iptables -N DLP_BLOCK
    iptables -I FORWARD 1 -j DLP_BLOCK
    # Offloading merges packets and confuses the sniffer.
    for nic in "$IN_IF" "$OUT_IF"; do ethtool -K "$nic" gro off gso off tso off lro off 2>/dev/null || true; done
    echo "Gateway rules are active." ;;
  down) remove; echo "Gateway rules removed." ;;
  status) iptables -S; iptables -t nat -S ;;
  *) echo "Usage: sudo bash scripts/firewall.sh up|down|status" >&2; exit 1 ;;
esac
