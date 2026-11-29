#!/usr/bin/env bash
# BSCS3114 Chapter 4 - create YOUR weak RSA public key + encrypted message (Mini-CTF): work/weak_rsa.txt
set -euo pipefail
cd "$(dirname "$0")"
. ../common/bscs.sh
mkdir -p work
export BSCS_SEED="$(printf '%s:%s:ch04' "$(bscs_sid)" "$(cat /etc/machine-id)" | sha256sum | cut -c1-24)"
export BSCS_FLAG="$(bscs_flag small_rsa_keys_fall_apart)"
python3 - <<'PY'
import os, random
rnd = random.Random(int(os.environ["BSCS_SEED"], 16))

def is_prime(n):
    if n < 2: return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0: return n == p
    d, s = n - 1, 0
    while d % 2 == 0: d, s = d // 2, s + 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True

def prime(bits):
    while True:
        c = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c): return c

e = 65537
while True:
    p, q = prime(40), prime(40)
    if p != q and (p - 1) % e and (q - 1) % e: break
n = p * q
msg = os.environ["BSCS_FLAG"].encode()
# encrypt the flag in 8-byte blocks (each block < n) - textbook RSA, lab only
blocks = [pow(int.from_bytes(msg[i:i + 8], "big"), e, n) for i in range(0, len(msg), 8)]
with open("work/weak_rsa.txt", "w") as f:
    f.write("# NorthStar legacy RSA public key (80-bit modulus) and an encrypted message\n")
    f.write(f"n = {n}\ne = {e}\nc = {' '.join(map(str, blocks))}\n")
print("created: work/weak_rsa.txt")
PY
