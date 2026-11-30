#!/usr/bin/env bash
# BSCS3114 Chapter 9 - a tiny firewall to ENFORCE segmentation between zones.
# Think of Kali as a host in the "edge" (web) zone. These rules decide whether the
# edge zone may reach the "core" data zone (db 172.30.9.20, files 172.30.9.30).
#
#   sudo ./firewall.sh deny    block the edge host from reaching the data tier
#   sudo ./firewall.sh allow   remove the block
#   sudo ./firewall.sh status  show the current rules
#
# It filters this host's own traffic to the data tier (OUTPUT chain) so you can
# see lateral movement succeed, then fail, without touching the containers.
set -euo pipefail
CORE="172.30.9.20 172.30.9.30"
case "${1:-}" in
  deny)
    for ip in $CORE; do
      iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null || iptables -I OUTPUT -d "$ip" -j DROP
    done
    echo "[firewall] edge -> data tier is now DENIED ($CORE)";;
  allow)
    for ip in $CORE; do
      while iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null; do iptables -D OUTPUT -d "$ip" -j DROP; done
    done
    echo "[firewall] edge -> data tier is ALLOWED again";;
  status)
    iptables -S OUTPUT | grep -E '172\.30\.9\.(20|30)' || echo "(no ch09 rules)";;
  *)
    echo "usage: sudo ./firewall.sh deny|allow|status" >&2; exit 2;;
esac
