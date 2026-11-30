#!/usr/bin/env bash
# BSCS3114 Chapter 6 Mini-CTF - exchange the token from the AUTHENTIC release for your FLAG.
#   ./reveal.sh <token>
# The token lives only in the release note whose signature is VALID under
# keys/northstar_pub.pem. A forged note has a wrong signature - verify first.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -s work/.answers ]]; then
  echo "run ./setup.sh first" >&2; exit 1
fi
want="$(sed -n 1p work/.answers)"
flag="$(sed -n 2p work/.answers)"
got="${1:-}"
if [[ -z "$got" ]]; then
  echo "usage: ./reveal.sh <token-from-the-authentic-release>" >&2; exit 2
fi
if [[ "$got" == "$want" ]]; then
  echo "[+] Correct - you trusted the signature, not the message."
  echo "    FLAG: $flag"
else
  echo "[-] Wrong token. Re-check: which release is VALID under keys/northstar_pub.pem?"
  echo "    python3 verify.py verify keys/northstar_pub.pem ctf/release-N.txt ctf/release-N.sig"
  exit 1
fi
