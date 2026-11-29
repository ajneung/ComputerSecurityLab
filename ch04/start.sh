#!/usr/bin/env bash
# BSCS3114 Chapter 4 - start the NorthStar deployment server (ssh deploy@172.30.4.10)
#   ./start.sh            password login allowed   (Lab Part 1)
#   ./start.sh hardened   key-only login: copies ~/.ssh/id_ed25519.pub into the server (Lab Part 2)
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
mkdir -p keys/host
# keep the same server host key across restarts (otherwise ssh warns that the host key changed)
[[ -s keys/host/ssh_host_ed25519_key ]] || ssh-keygen -q -t ed25519 -N "" -C ns-deploy -f keys/host/ssh_host_ed25519_key
AUTH=yes
if [[ "${1:-}" == "hardened" ]]; then
  [[ -s "$HOME/.ssh/id_ed25519.pub" ]] || { echo "~/.ssh/id_ed25519.pub not found - create it first (Lab Part 2, step 1)"; exit 1; }
  cp "$HOME/.ssh/id_ed25519.pub" keys/authorized_keys
  AUTH=no
fi
printf 'DEPLOY_PASS=%s\nPASSWORD_AUTH=%s\nFLAG_SSH=%s\n' "Deploy@2026" "$AUTH" "$(bscs_flag keys_beat_passwords)" > .env
docker compose up -d --force-recreate
echo "waiting for sshd ..."
for i in $(seq 1 60); do
  docker logs ch04-server 2>&1 | grep -q "Server listening" && break
  sleep 1
done
docker logs ch04-server 2>&1 | grep -E "ready|Server listening" | head -2
