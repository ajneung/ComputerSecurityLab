#!/usr/bin/env bash
# BSCS3114 Chapter 9 - NorthStar flat network
#   ./start.sh         up (writes .env with your personal FLAG)
#   ./start.sh stop    down
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
if [[ "${1:-}" == "stop" ]]; then
  docker compose down --remove-orphans >/dev/null 2>&1 || true
  echo "ch09 stopped"; exit 0
fi
printf 'FLAG_LATERAL=%s\n' "$(bscs_flag flat_network_let_me_reach_the_database)" > .env
docker compose up -d --remove-orphans
echo "flat network up: web=172.30.9.10  db=172.30.9.20  files=172.30.9.30"
echo "scan it from Kali:  nmap 172.30.9.0/24"
