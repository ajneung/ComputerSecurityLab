#!/usr/bin/env bash
# BSCS3114 Chapter 8 - start the NorthStar Shop vulnerable web app
#   ./start.sh          build + run (writes .env with your personal FLAG)
#   ./start.sh stop     stop and remove the containers
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
if [[ "${1:-}" == "stop" ]]; then
  docker compose down --remove-orphans >/dev/null 2>&1 || true
  echo "ch08 stopped"; exit 0
fi
printf 'FLAG_SQLI=%s\n' "$(bscs_flag sql_injection_bypassed_the_login)" > .env
docker compose up -d --build --remove-orphans
echo "NorthStar Shop is up at http://172.30.8.10"
echo "try:  curl http://172.30.8.10/"
