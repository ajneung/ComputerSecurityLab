#!/usr/bin/env python3
"""Textbook RSA for learning (BSCS3114 Chapter 4) - never use textbook RSA in real systems.

  python3 rsa_toy.py demo                               step-by-step RSA with small primes
  python3 rsa_toy.py factor <n>                         factor a SMALL modulus (Pollard's rho)
  python3 rsa_toy.py decrypt --n N --d D --c "c1 c2 .." decrypt 8-byte blocks to text
"""
import argparse
import math
import random
import time


def demo():
    p, q, e = 61, 53, 17
    n, phi = p * q, (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = 65                      # the letter 'A'
    c = pow(m, e, n)
    print(f"1) choose primes      p = {p}, q = {q}")
    print(f"2) modulus            n = p*q = {n}")
    print(f"3) Euler phi          phi(n) = (p-1)(q-1) = {phi}")
    print(f"4) public exponent    e = {e}            (gcd(e, phi) = {math.gcd(e, phi)})")
    print(f"5) private exponent   d = e^-1 mod phi = {d}   (check: e*d mod phi = {e * d % phi})")
    print(f"   public key  = (n={n}, e={e})   private key = (n={n}, d={d})")
    print(f"6) encrypt  m = {m} ('A')  ->  c = m^e mod n = {c}")
    print(f"7) decrypt  c = {c}  ->  m = c^d mod n = {pow(c, d, n)}")
    s = pow(m, d, n)
    print(f"8) sign     s = m^d mod n = {s}   verify: s^e mod n = {pow(s, e, n)} == m")


def rho(n):
    if n % 2 == 0:
        return 2
    while True:
        x = y = random.randrange(2, n)
        c, d = random.randrange(1, n), 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


def factor(n):
    t = time.time()
    p = rho(n)
    q = n // p
    print(f"n = {n}  ({n.bit_length()} bits)")
    print(f"p = {min(p, q)}")
    print(f"q = {max(p, q)}")
    print(f"factored in {time.time() - t:.2f} s")


def decrypt(n, d, cs):
    out = b""
    for c in cs.split():
        m = pow(int(c), d, n)
        out += m.to_bytes((m.bit_length() + 7) // 8, "big")
    print(out.decode(errors="replace"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["demo", "factor", "decrypt"])
    ap.add_argument("value", nargs="?")
    ap.add_argument("--n", type=int)
    ap.add_argument("--d", type=int)
    ap.add_argument("--c")
    a = ap.parse_args()
    if a.action == "demo":
        demo()
    elif a.action == "factor":
        n = int(a.value)
        if n.bit_length() > 128:
            raise SystemExit("too large for this lab tool - that is the point of real RSA key sizes")
        factor(n)
    else:
        decrypt(a.n, a.d, a.c)
