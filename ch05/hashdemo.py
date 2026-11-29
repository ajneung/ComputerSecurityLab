#!/usr/bin/env python3
"""Password hashing: fast hash vs salt vs slow hash (BSCS3114 Chapter 5).

  python3 hashdemo.py speed              how many guesses/second each scheme allows
  python3 hashdemo.py rainbow            why an unsalted hash leaks that two users share a password
  python3 hashdemo.py verify <password>  verify against bcrypt and argon2 sample hashes
"""
import argparse
import hashlib
import os
import time

import bcrypt
from argon2 import PasswordHasher


def speed():
    pw = b"Sunshine-2026"
    n = 20000
    t = time.time(); [hashlib.sha256(pw).hexdigest() for _ in range(n)]; sha = n / (time.time() - t)
    t = time.time(); [hashlib.sha256(os.urandom(16) + pw).hexdigest() for _ in range(n)]; salted = n / (time.time() - t)
    nb = 200
    bc = bcrypt.gensalt(rounds=10); t = time.time(); [bcrypt.hashpw(pw, bc) for _ in range(nb)]; bcr = nb / (time.time() - t)
    ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=1)
    na = 40; t = time.time(); [ph.hash(pw) for _ in range(na)]; ar = na / (time.time() - t)
    print(f"{'scheme':<22}{'guesses/second':>16}   note")
    print(f"{'SHA-256 (no salt)':<22}{sha:>16,.0f}   fast hash - billions/s on a GPU")
    print(f"{'SHA-256 (salted)':<22}{salted:>16,.0f}   salt stops precomputation, still fast")
    print(f"{'bcrypt (cost 10)':<22}{bcr:>16,.0f}   deliberately slow (work factor)")
    print(f"{'argon2id (64 MB)':<22}{ar:>16,.0f}   slow AND memory-hard (resists GPUs)")
    print("\nA weak password falls fast to SHA-256, but a slow hash buys time to detect and respond.")


def rainbow():
    users = {"alice": "sunshine", "bob": "sunshine", "carol": "p@ssw0rd!"}
    print("Unsalted SHA-256 (what a leaked database of fast hashes looks like):")
    for u, p in users.items():
        print(f"  {u:6} {hashlib.sha256(p.encode()).hexdigest()}")
    print("  -> alice and bob have the SAME hash, so you can see they reuse a password,")
    print("     and one precomputed table (rainbow table) cracks everyone at once.\n")
    print("Salted (bcrypt) - the same password gives different hashes, no sharing is visible:")
    for u, p in users.items():
        print(f"  {u:6} {bcrypt.hashpw(p.encode(), bcrypt.gensalt(rounds=8)).decode()}")


SAMPLE_BCRYPT = bcrypt.hashpw(b"Sunshine-2026", bcrypt.gensalt(rounds=10))
SAMPLE_ARGON = PasswordHasher().hash("Sunshine-2026")


def verify(pw):
    ok_b = bcrypt.checkpw(pw.encode(), SAMPLE_BCRYPT)
    try:
        ok_a = PasswordHasher().verify(SAMPLE_ARGON, pw)
    except Exception:
        ok_a = False
    print(f"bcrypt  : {'MATCH' if ok_b else 'no match'}")
    print(f"argon2id: {'MATCH' if ok_a else 'no match'}")
    print("(the correct password for the sample hashes is 'Sunshine-2026')")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["speed", "rainbow", "verify"])
    ap.add_argument("password", nargs="?")
    a = ap.parse_args()
    if a.action == "speed":
        speed()
    elif a.action == "rainbow":
        rainbow()
    else:
        verify(a.password or "")
