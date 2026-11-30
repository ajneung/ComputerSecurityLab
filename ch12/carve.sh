#!/usr/bin/env bash
# BSCS3114 Chapter 12 - carve hidden data that was appended after a JPEG's
# end-of-image (EOI, FF D9) marker, then decode it. A common data-hiding trick
# that a forensic examiner finds with binwalk / tail / xxd.
#   ./carve.sh evidence/photo_exhibit.jpg
set -euo pipefail
f="${1:?usage: ./carve.sh <file.jpg>}"
echo "[*] structure (binwalk may flag trailing data):"
binwalk "$f" 2>/dev/null | head -8 || true
echo "[*] carved + decoded exhibit:"
# the trailing line we hid is 'base64): <b64>' - pull the last base64 token and decode it
grep -ao 'base64): [A-Za-z0-9+/=]*' "$f" | tail -1 | sed 's/base64): //' | base64 -d
echo
