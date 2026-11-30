#!/usr/bin/env python3
"""BSCS3114 Chapter 6 - tiny Ed25519 sign / verify helper.

Usage:
  python3 verify.py genkey  <priv.pem> <pub.pem>
  python3 verify.py sign    <priv.pem> <file> <sig>
  python3 verify.py verify  <pub.pem>  <file> <sig>

'verify' prints VALID or INVALID and exits 0 / 1 so it can drive scripts.
Ed25519 signs the raw message (no separate hash step is exposed to the user);
internally it hashes with SHA-512 - the point students should see is that only
the holder of the private key can produce a signature the public key accepts.
"""
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def _load_priv(p):
    return serialization.load_pem_private_key(open(p, "rb").read(), password=None)


def _load_pub(p):
    return serialization.load_pem_public_key(open(p, "rb").read())


def genkey(priv, pub):
    k = Ed25519PrivateKey.generate()
    open(priv, "wb").write(k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    open(pub, "wb").write(k.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
    print("wrote", priv, "and", pub)


def sign(priv, f, sig):
    k = _load_priv(priv)
    s = k.sign(open(f, "rb").read())
    open(sig, "wb").write(s)
    print("signed", f, "->", sig, f"({len(s)} bytes)")


def verify(pub, f, sig):
    k = _load_pub(pub)
    try:
        k.verify(open(sig, "rb").read(), open(f, "rb").read())
    except InvalidSignature:
        print(f"INVALID  - signature on {f} does NOT match this public key")
        sys.exit(1)
    print(f"VALID    - signature on {f} matches this public key")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd, args = sys.argv[1], sys.argv[2:]
    try:
        {"genkey": genkey, "sign": sign, "verify": verify}[cmd](*args)
    except KeyError:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
