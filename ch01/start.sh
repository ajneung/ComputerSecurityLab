#!/usr/bin/env bash
# BSCS3114 Chapter 1 - start the NorthStar staff portal
#   ./start.sh        plain HTTP  (Lab Part 1)
#   ./start.sh tls    HTTPS       (Lab Part 2, needs certs/shop.crt and certs/shop.key)
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
TLS=0
if [[ "${1:-}" == "tls" ]]; then
  [[ -s certs/shop.crt && -s certs/shop.key ]] || { echo "certs/shop.crt or certs/shop.key missing - create them first (Lab Part 2, step 1)"; exit 1; }
  TLS=1
fi
printf 'TLS=%s\nADMIN_PASS=%s\n' "$TLS" "$(bscs_flag http_is_a_postcard)" > .env
docker compose up -d --force-recreate
