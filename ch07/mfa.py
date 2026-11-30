#!/usr/bin/env python3
"""BSCS3114 Chapter 7 - a self-contained TOTP (RFC 6238) demo, the math behind
authenticator apps (Google Authenticator, etc.).

  python3 mfa.py now    <base32-secret>          # the 6-digit code valid right now
  python3 mfa.py verify <base32-secret> <code>   # VALID / INVALID (accepts +/-1 step)

TOTP = HOTP where the counter is "how many 30-second steps since 1970". The server
and the app share one secret and compute the same code independently - no code ever
travels except the 6 digits the user types. This is "something you have".
"""
import sys, hmac, hashlib, base64, struct, time

STEP = 30
DIGITS = 6


def hotp(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(code).zfill(DIGITS)


def now(secret):
    c = int(time.time() // STEP)
    print(f"code: {hotp(secret, c)}   (valid ~{STEP - int(time.time()) % STEP}s more)")


def verify(secret, code):
    c = int(time.time() // STEP)
    for d in (-1, 0, 1):                       # tolerate small clock drift
        if hmac.compare_digest(hotp(secret, c + d), code.zfill(DIGITS)):
            print("VALID   - code accepted"); return
    print("INVALID - wrong or expired code"); sys.exit(1)


def main():
    a = sys.argv[1:]
    try:
        {"now": now, "verify": verify}[a[0]](*a[1:])
    except (KeyError, TypeError):
        print(__doc__); sys.exit(2)


if __name__ == "__main__":
    main()
