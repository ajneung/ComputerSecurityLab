#!/usr/bin/env python3
"""AES-256-GCM with a key derived from a passphrase (BSCS3114 Chapter 3).

  python3 aes_gcm.py demo                         encrypt, decrypt, then tamper with one byte
  python3 aes_gcm.py encrypt <in> <out> --pass P  encrypt a file
  python3 aes_gcm.py decrypt <in> --pass P        decrypt a file (e.g. work/vault.bin)

File format: b"NSV1" | salt(16) | nonce(12) | ciphertext+tag ; AAD = b"vault-v1"
Key = PBKDF2-HMAC-SHA256(passphrase, salt, 200000 iterations, 32 bytes)
"""
import argparse
import secrets
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC, AAD = b"NSV1", b"vault-v1"


def derive(phrase: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, 200_000).derive(phrase.encode())


def encrypt(data: bytes, phrase: str) -> bytes:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)   # never reuse a nonce with the same key
    return MAGIC + salt + nonce + AESGCM(derive(phrase, salt)).encrypt(nonce, data, AAD)


def decrypt(blob: bytes, phrase: str) -> bytes:
    if blob[:4] != MAGIC:
        sys.exit("not an NSV1 vault file")
    salt, nonce, ct = blob[4:20], blob[20:32], blob[32:]
    return AESGCM(derive(phrase, salt)).decrypt(nonce, ct, AAD)


def demo():
    msg = b"FROM=NorthStar;TO=Supplier-A;AMOUNT=000100;CUR=THB"
    blob = bytearray(encrypt(msg, "demo-passphrase"))
    print("plaintext  :", msg.decode())
    print("salt|nonce :", blob[4:20].hex(), blob[20:32].hex())
    print("ciphertext :", blob[32:-16].hex())
    print("auth tag   :", blob[-16:].hex())
    print("decrypt    :", decrypt(bytes(blob), "demo-passphrase").decode())
    pos = 32 + msg.index(b"AMOUNT=") + 7
    blob[pos] ^= ord("0") ^ ord("9")                       # same bit-flipping attack as ctr_flip.py
    print("tampered 1 byte of the ciphertext ...")
    try:
        decrypt(bytes(blob), "demo-passphrase")
    except InvalidTag:
        print("decrypt    : InvalidTag -> message REJECTED (integrity protected)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["demo", "encrypt", "decrypt"])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--pass", dest="phrase")
    a = ap.parse_args()
    if a.action == "demo":
        demo()
    elif a.action == "encrypt":
        open(a.files[1], "wb").write(encrypt(open(a.files[0], "rb").read(), a.phrase))
        print("encrypted ->", a.files[1])
    else:
        try:
            sys.stdout.write(decrypt(open(a.files[0], "rb").read(), a.phrase).decode())
        except InvalidTag:
            sys.exit("InvalidTag: wrong passphrase or the file was modified")
