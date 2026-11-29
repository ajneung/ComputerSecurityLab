#!/usr/bin/env bash
# BSCS3114 Chapter 5 Mini-CTF - prove you cracked both weak passwords to get your FLAG
#   ./reveal.sh <deploy-password> <backup-password>
set -euo pipefail
cd "$(dirname "$0")"
[[ -s work/.answers ]] || { echo "run ./setup.sh first"; exit 1; }
want_d=$(sed -n 1p work/.answers); want_b=$(sed -n 2p work/.answers); flag=$(sed -n 3p work/.answers)
if [[ "${1:-}" == "$want_d" && "${2:-}" == "$want_b" ]]; then
  echo "correct! deploy and backup passwords cracked."
  echo "$flag"
else
  echo "not yet - crack the deploy and backup hashes in work/shadow.txt first"
  echo "usage: ./reveal.sh <deploy-password> <backup-password>"
  exit 1
fi
