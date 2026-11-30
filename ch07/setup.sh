#!/usr/bin/env bash
# BSCS3114 Chapter 7 - generate YOUR personal authentication lab files in ./work
#   work/token.jwt     a "user" session token (HS256, signed with a WEAK secret)   - Lab Part 1 / Mini-CTF
#   work/.secret       the server's signing secret (hidden; used by gate.py secure)
#   work/totp.secret   YOUR MFA shared secret (base32) for the TOTP demo           - Lab Part 2
#   work/billing.csv   a file to practise least-privilege permissions on           - Lab Part 2
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
export BSCS_SEED="$(printf '%s:%s:ch07' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag crack_the_secret_forge_the_token)"
mkdir -p work
WL=/usr/share/wordlists/rockyou.txt
[[ -f "$WL" ]] || { echo "extracting rockyou..."; sudo gunzip -k "$WL.gz"; }

python3 - "$WL" <<'PY'
import os, sys, json, hmac, hashlib, base64, time, random
seed = os.environ["BSCS_SEED"]
rnd = random.Random(int(seed, 16))

def b64(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

# pick a WEAK signing secret from the top of rockyou (so it is crackable in seconds)
top = []
with open(sys.argv[1], encoding="latin-1") as f:
    for i, line in enumerate(f):
        if i >= 2000: break
        w = line.rstrip("\n")
        if 4 <= len(w) <= 12: top.append(w)
secret = rnd.choice(top)
open("work/.secret", "w").write(secret + "\n"); os.chmod("work/.secret", 0o600)

# a normal USER token, correctly signed with that secret
hdr = {"alg": "HS256", "typ": "JWT"}
pay = {"sub": "northstar", "role": "user", "iat": int(time.time()), "exp": int(time.time()) + 86400}
si = b64(json.dumps(hdr, separators=(",", ":")).encode()) + "." + b64(json.dumps(pay, separators=(",", ":")).encode())
sig = b64(hmac.new(secret.encode(), si.encode(), hashlib.sha256).digest())
open("work/token.jwt", "w").write(si + "." + sig + "\n")

# a base32 TOTP secret for the MFA demo (deterministic per student)
totp = base64.b32encode(hashlib.sha256((seed + ":totp").encode()).digest()[:20]).decode().rstrip("=")
open("work/totp.secret", "w").write(totp + "\n")

# a file for the least-privilege exercise
open("work/billing.csv", "w").write("invoice,amount\nINV-1001,1200\nINV-1002,980\n")

open("work/.answers", "w").write(os.environ["BSCS_FLAG"] + "\n"); os.chmod("work/.answers", 0o600)
print("created: work/token.jwt  work/totp.secret  work/billing.csv")
print("your TOTP (MFA) secret:", totp)
PY

echo "Mini-CTF: the user token is signed with a weak secret. Crack it, forge an admin"
echo "          token, and present it to:  python3 gate.py secure work/admin.jwt"
