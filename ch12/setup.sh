#!/usr/bin/env bash
# BSCS3114 Chapter 12 - stage a digital-forensics evidence set (safe, inert data).
#   evidence/photo_exhibit.jpg   a real JPEG with EXIF metadata + hidden trailing data  - carving
#   evidence/incident_note.txt   a seized note with attacker metadata                   - examination
#   evidence/manifest.sha256     the acquisition hash manifest (chain of custody)        - integrity
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
export BSCS_SEED="$(printf '%s:%s:ch12' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag chain_of_custody_and_a_hidden_exhibit)"
rm -rf evidence work && mkdir -p evidence work

python3 - <<'PY'
import os, base64
from PIL import Image
seed = os.environ["BSCS_SEED"]
# a small, real JPEG that forensic tools recognise as an image
img = Image.new("RGB", (96, 64), (33, 37, 48))
img.save("evidence/photo_exhibit.jpg", "JPEG", quality=85)
# hide a base64 "exhibit" AFTER the JPEG end-of-image marker (data hiding)
hidden = base64.b64encode(("exhibit-A :: " + os.environ["BSCS_FLAG"]).encode()).decode()
with open("evidence/photo_exhibit.jpg", "ab") as f:
    f.write(b"\n# trailing-data(base64): " + hidden.encode() + b"\n")
# a seized note (its 'metadata' header is a clue to the suspect)
open("evidence/incident_note.txt", "w").write(
    "author: deploy@northstar (account was compromised)\n"
    f"host: web-01  case: NS-IR-{seed[:6]}\n"
    "note: schedule exfil after hours; cover tracks in logs.\n")
open("work/.answers", "w").write(os.environ["BSCS_FLAG"] + "\n"); os.chmod("work/.answers", 0o600)
PY

# set EXIF metadata on the exhibit (what an examiner would pull with exiftool)
exiftool -q -overwrite_original \
  -Artist="deploy@northstar (compromised)" \
  -Comment="exhibit photo - see trailing data after EOI" \
  evidence/photo_exhibit.jpg

# acquisition manifest: hash every exhibit now, at the moment of seizure
( cd evidence && sha256sum photo_exhibit.jpg incident_note.txt > manifest.sha256 )

echo "staged evidence/ with manifest.sha256 (acquisition hashes)."
echo "Verify integrity:   cd evidence && sha256sum -c manifest.sha256"
echo "Carve the exhibit:  ./carve.sh evidence/photo_exhibit.jpg"
