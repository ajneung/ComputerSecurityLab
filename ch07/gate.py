#!/usr/bin/env python3
"""BSCS3114 Chapter 7 - two versions of an "admin panel" gate for one JWT.

  python3 gate.py naive  <token.jwt>     # VULNERABLE: reads role, does NOT verify the signature
  python3 gate.py secure <token.jwt>     # verifies HS256 signature + rejects alg:none + checks exp

The naive gate is fooled by a forged alg:none token. The secure gate is not -
to pass it you must sign with the real secret, so a WEAK secret is the whole risk.
Reach admin on the secure gate and it hands you your FLAG.
"""
import sys, json, hmac, hashlib, base64, time


def b64url_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(si, secret):
    return base64.urlsafe_b64encode(
        hmac.new(secret.encode(), si.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()


def payload_of(tok):
    return json.loads(b64url_dec(tok.split(".")[1]))


def naive(path):
    tok = open(path).read().strip()
    role = payload_of(tok).get("role")
    # BUG: trusts the payload without verifying the signature at all
    if role == "admin":
        print("[naive gate] ACCESS GRANTED - welcome, admin  (signature never checked!)")
    else:
        print(f"[naive gate] role={role} - access denied")


def secure(path):
    tok = open(path).read().strip()
    try:
        secret = open("work/.secret").read().strip()
    except FileNotFoundError:
        sys.exit("run ./setup.sh first")
    header, body, sig = tok.split(".")
    alg = json.loads(b64url_dec(header)).get("alg")
    si = header + "." + body
    if alg != "HS256":
        print(f"[secure gate] REJECTED - alg={alg} not allowed (alg:none / confusion blocked)"); sys.exit(1)
    if not hmac.compare_digest(sign(si, secret), sig):
        print("[secure gate] REJECTED - signature invalid (wrong secret)"); sys.exit(1)
    p = payload_of(tok)
    if p.get("exp", 0) < time.time():
        print("[secure gate] REJECTED - token expired"); sys.exit(1)
    if p.get("role") != "admin":
        print(f"[secure gate] signature OK but role={p.get('role')} - not admin"); sys.exit(1)
    flag = open("work/.answers").read().strip()
    print("[secure gate] ACCESS GRANTED - valid admin token")
    print("    FLAG:", flag)


def main():
    a = sys.argv[1:]
    try:
        {"naive": naive, "secure": secure}[a[0]](a[1])
    except (KeyError, IndexError):
        print(__doc__); sys.exit(2)


if __name__ == "__main__":
    main()
