#!/usr/bin/env bash
# BSCS3114 Chapter 11 - recover the post-incident scene from clean backups.
# This is the defender's lesson: good, offline backups make ransomware survivable.
#   ./restore.sh
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -d sandbox/backup ]]; then echo "run ./setup.sh first" >&2; exit 1; fi
echo "[*] before recovery:"; ls sandbox/victim
# remove the affected placeholders and the note, restore clean copies from backup
rm -f sandbox/victim/*.locked sandbox/victim/READ_ME_RECOVERY.txt
cp -f sandbox/backup/* sandbox/victim/
echo "[+] restored from backup:"; ls sandbox/victim
echo "[=] lesson: 3-2-1 backups (3 copies, 2 media, 1 offline) make recovery possible without paying."
