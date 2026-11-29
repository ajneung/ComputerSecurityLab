#!/usr/bin/env bash
# BSCS3114 Chapter 1 Mini-CTF: record YOUR personal capture file ctf/ch01-ctf.pcapng (about 1 minute)
# Requires the Part 1 lab running:  ./start.sh
set -euo pipefail
cd "$(dirname "$0")"
. ../../common/bscs.sh
NET=ch01_labnet
OUT=ch01-ctf.pcapng
IMG=python:3.13-slim
FLAG_FTP="$(bscs_flag ftp_sends_everything_in_clear)"
FLAG_DNS="$(bscs_flag dns_tunnels_whisper_data_out)"
docker network inspect $NET >/dev/null 2>&1 || { echo "lab network not found - run ../start.sh first"; exit 1; }
cleanup() { docker rm -f ctf-ftpd ctf-ftpc ctf-dns >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
echo "[1/3] starting backup FTP server ..."
docker run -d --name ctf-ftpd --network $NET --ip 172.30.1.50 -e FLAG_FTP="$FLAG_FTP" -v "$PWD":/x:ro $IMG \
  sh -c "pip install -q pyftpdlib && python -u /x/ctf_actors.py ftpserver" >/dev/null
sleep 15
echo "[2/3] recording 45 seconds of office traffic ..."
sudo tshark -i br-ch01 -a duration:45 -w "/tmp/$OUT" -q &
CAP=$!
sleep 2
docker run -d --name ctf-ftpc --network $NET --ip 172.30.1.30 -v "$PWD":/x:ro $IMG python -u /x/ctf_actors.py ftpclient >/dev/null
docker run -d --name ctf-dns  --network $NET --ip 172.30.1.40 -e FLAG_DNS="$FLAG_DNS" -v "$PWD":/x:ro $IMG python -u /x/ctf_actors.py dnsexfil >/dev/null
wait $CAP
sudo cp "/tmp/$OUT" "$OUT" && sudo chown "$USER:$USER" "$OUT"
echo "[3/3] done: $(pwd)/$OUT  ($(capinfos -c -M "$OUT" | awk -F: '/Number of packets/{gsub(/ /,"",$2);print $2}') packets)"
