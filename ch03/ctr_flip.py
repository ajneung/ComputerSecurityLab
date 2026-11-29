#!/usr/bin/env python3
"""Bit-flipping on AES-CTR: confidentiality is not integrity (BSCS3114 Chapter 3).

The bank encrypts a transfer order with AES-256-CTR (no authentication tag).
The attacker does NOT know the key, but knows the message format, so he can
XOR the ciphertext to change the amount. The bank decrypts and accepts it.
"""
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

key, nonce = secrets.token_bytes(32), secrets.token_bytes(16)
order = b"FROM=NorthStar;TO=Supplier-A;AMOUNT=000100;CUR=THB"


def ctr(data):
    c = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return c.update(data) + c.finalize()


ct = bytearray(ctr(order))
print("[bank]     plaintext :", order.decode())
print("[network]  ciphertext:", bytes(ct).hex())

# attacker: knows position and old value of AMOUNT, wants 999999
pos = order.index(b"AMOUNT=") + 7
old, new = b"000100", b"999999"
for i in range(len(old)):
    ct[pos + i] ^= old[i] ^ new[i]
print("[attacker] flipped   :", bytes(ct).hex(), "(key not needed)")

print("[bank]     decrypted :", ctr(bytes(ct)).decode(), "  <-- accepted, no error!")
