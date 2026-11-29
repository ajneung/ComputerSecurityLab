#!/usr/bin/env bash
# BSCS3114 Chapter 2 - NorthStar legacy network
#   ./start.sh            legacy (vulnerable) servers   - Lab Part 1 / Mini-CTF
#   ./start.sh hardened   hardened configuration        - Lab Part 2
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
FLAG_ROBOTS="$(bscs_flag robots_txt_is_a_map_for_attackers)"
printf 'FLAG_REDIS=%s\nFLAG_DEBUG=%s\n' "$(bscs_flag unauthenticated_redis_talks)" "$(bscs_flag full_port_scans_find_forgotten_doors)" > .env
mkdir -p legacy/www/backup-2024
cat > legacy/www/backup-2024/README.txt <<TXT
Old DB dumps were moved off this server.
Ticket NS-OPS-117 closed by: it-admin
$FLAG_ROBOTS
TXT
# stop every container of this lab (legacy and hardened) before switching
docker compose down --remove-orphans >/dev/null 2>&1 || true
docker compose -f docker-compose.yml -f hardened.yml down --remove-orphans >/dev/null 2>&1 || true
if [[ "${1:-}" == "hardened" ]]; then
  docker compose -f docker-compose.yml -f hardened.yml up -d --remove-orphans
else
  docker compose up -d
fi
