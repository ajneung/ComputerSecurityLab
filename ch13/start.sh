#!/usr/bin/env bash
# BSCS3114 Chapter 13 (Capstone) - start the NorthStar assessment target
#   ./start.sh         build + run (writes .env with your two personal flags)
#   ./start.sh stop    stop and remove
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
if [[ "${1:-}" == "stop" ]]; then
  docker compose down --remove-orphans >/dev/null 2>&1 || true
  echo "ch13 stopped"; exit 0
fi
printf 'FLAG_FOOTHOLD=%s\nFLAG_CROWN=%s\n' \
  "$(bscs_flag web_sqli_gave_me_a_foothold)" "$(bscs_flag path_traversal_reached_the_crown_jewel)" > .env
docker compose up -d --build --remove-orphans
echo "NorthStar target is up at http://172.30.13.10"
echo "Scope: 172.30.13.0/24 only. Start with recon:  nmap -Pn -p- 172.30.13.10"
