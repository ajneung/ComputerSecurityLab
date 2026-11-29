#!/usr/bin/env bash
# BSCS3114 Chapter 5 - generate YOUR personal lab files in ./work
#   work/firmware.bin      a "firmware" file (for CRC vs SHA-256)                 - Lab Part 1
#   work/shadow.txt        /etc/shadow-style hashes to crack                      - Lab Part 2 / Mini-CTF
#   work/invoice.txt       an invoice protected by an HMAC (Lab Part 2)
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
mkdir -p work
export BSCS_SEED="$(printf '%s:%s:ch05' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag salt_and_slow_hashing_win)"
export BSCS_SID="$SID"
python3 - <<'PY'
import os, hashlib, hmac, secrets, random
from passlib.hash import sha512_crypt
rnd = random.Random(int(os.environ["BSCS_SEED"], 16))

# 1) firmware: 4 KB of deterministic bytes for the CRC / SHA-256 demo
fw = bytes(rnd.getrandbits(8) for _ in range(4096))
open("work/firmware.bin", "wb").write(fw)

# 2) deploy + backup use rockyou passwords (crackable); vault uses a long random one (resists)
weak = ["sunshine", "iloveyou", "princess1", "qwerty123", "football", "superman", "trustno1",
        "babygirl", "monkey12", "chocolate", "jennifer", "michael1", "whatever", "samsung1"]
rnd.shuffle(weak)
pw_deploy, pw_backup = weak[0], weak[1]
pw_vault = secrets.token_urlsafe(18)                         # strong: not in any wordlist
lines = []
for user, pw in [("deploy", pw_deploy), ("backup", pw_backup), ("vault", pw_vault)]:
    salt = "".join(rnd.choice("./0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16))
    h = sha512_crypt.using(salt=salt, rounds=5000).hash(pw)   # standard $6$ crypt, fast (crackable)
    lines.append(f"{user}:{h}:20000:0:99999:7:::")
open("work/shadow.txt", "w").write("\n".join(lines) + "\n")
# the FLAG is released by reveal.sh only to someone who cracked BOTH weak passwords
open("work/.answers", "w").write(f"{pw_deploy}\n{pw_backup}\n{os.environ['BSCS_FLAG']}\n")
os.chmod("work/.answers", 0o600)

# 3) invoice protected by an HMAC-SHA256 (the key is NOT in the file)
key = os.environ["BSCS_SEED"].encode()
body = f"INVOICE from NorthStar Shop\nto: Supplier-A\naccount: 111-2-33333\namount: 000100 THB\nref: {os.environ['BSCS_SID']}\n"
tag = hmac.new(key, body.encode(), hashlib.sha256).hexdigest()
open("work/invoice.txt", "w").write(body + f"hmac-sha256: {tag}\n")

print("created: work/firmware.bin  work/shadow.txt  work/invoice.txt")
PY
