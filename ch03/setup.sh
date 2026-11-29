#!/usr/bin/env bash
# BSCS3114 Chapter 3 - generate YOUR personal lab files in ./work
#   work/memo.enc.txt   memo encrypted with a classical shift cipher (Caesar) - Lab Part 1
#   work/logo.bmp       NorthStar logo used for the ECB demo                  - Lab Part 1
#   work/vault.bin      AES-256-GCM vault; its passphrase is inside the memo  - Mini-CTF
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
SID="$(bscs_sid)"
mkdir -p work
export BSCS_SEED="$(printf '%s:%s:ch03' "$SID" "$(cat /etc/machine-id)" | sha256sum | cut -c1-16)"
export BSCS_FLAG="$(bscs_flag aes_gcm_keeps_secrets_and_detects_lies)"
python3 - <<'PY'
import os, hashlib, json, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

seed = int(os.environ["BSCS_SEED"], 16)
words = ["orchid", "monsoon", "lantern", "jasmine", "harbor", "falcon", "tamarind", "glacier",
         "saffron", "thunder", "bamboo", "copper", "meadow", "nebula", "riverbank", "sapphire"]
phrase = "-".join(words[(seed >> (4 * i)) % len(words)] for i in range(3))
shift = seed % 25 + 1

memo = f"""TO ALL STAFF OF NORTHSTAR SHOP
THE SECURITY TEAM HAS MOVED THE CUSTOMER DATABASE BACKUP INTO AN ENCRYPTED VAULT.
THE VAULT USES THE ADVANCED ENCRYPTION STANDARD IN GALOIS COUNTER MODE.
PLEASE REMEMBER THAT THE PASSPHRASE FOR THE VAULT IS {phrase.upper()}
DO NOT WRITE THE PASSPHRASE ON PAPER AND DO NOT SEND IT BY EMAIL.
THE OLD CIPHER THAT WE USED LAST YEAR WAS NOT SECURE BECAUSE EVERY LETTER WAS
REPLACED BY THE SAME OTHER LETTER, SO THE PATTERN OF THE LANGUAGE WAS STILL THERE.
IF YOU HAVE ANY QUESTION, PLEASE CONTACT THE IT DEPARTMENT.
"""
def caesar(t, k):
    return "".join(chr((ord(c) - 65 + k) % 26 + 65) if "A" <= c <= "Z" else c for c in t)
open("work/memo.enc.txt", "w").write(caesar(memo, shift))

# AES-256-GCM vault: key = PBKDF2-HMAC-SHA256(passphrase, salt, 200000)
salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 200_000).derive(phrase.encode())
ct = AESGCM(key).encrypt(nonce, ("NorthStar customer DB backup key\n" + os.environ["BSCS_FLAG"] + "\n").encode(), b"vault-v1")
open("work/vault.bin", "wb").write(b"NSV1" + salt + nonce + ct)

# 240x160 logo with large flat colour areas (ideal to show ECB patterns)
from PIL import Image, ImageDraw
img = Image.new("RGB", (240, 160), (255, 255, 255))
d = ImageDraw.Draw(img)
d.rectangle([0, 0, 239, 40], fill=(242, 106, 27))
d.polygon([(120, 50), (135, 95), (182, 95), (144, 122), (158, 158), (120, 136), (82, 158), (96, 122), (58, 95), (105, 95)], fill=(47, 47, 47))
d.rectangle([0, 150, 239, 159], fill=(242, 106, 27))
img.save("work/logo.bmp")
print("created: work/memo.enc.txt  work/logo.bmp  work/vault.bin")
PY
