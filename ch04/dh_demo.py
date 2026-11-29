#!/usr/bin/env python3
"""Diffie-Hellman key exchange (BSCS3114 Chapter 4).

Part A: classic DH with small numbers so every step can be checked by hand.
Part B: X25519 (elliptic-curve DH) as used in TLS 1.3 and SSH.
"""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

print("=== A) classic Diffie-Hellman (toy numbers) ===")
p, g = 23, 5                 # public: prime and generator
a, b = 6, 15                 # secret exponents of Alice and Bob
A, B = pow(g, a, p), pow(g, b, p)
print(f"public  p = {p}, g = {g}")
print(f"Alice   secret a = {a}  sends A = g^a mod p = {A}")
print(f"Bob     secret b = {b}  sends B = g^b mod p = {B}")
print(f"Alice   computes B^a mod p = {pow(B, a, p)}")
print(f"Bob     computes A^b mod p = {pow(A, b, p)}")
print(f"Eve     sees only p, g, A={A}, B={B}  -> must solve the discrete logarithm to find a or b")

print("\n=== B) X25519 (elliptic-curve Diffie-Hellman) ===")
alice, bob = X25519PrivateKey.generate(), X25519PrivateKey.generate()
raw = lambda k: k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
print("Alice public :", raw(alice))
print("Bob   public :", raw(bob))
s1 = alice.exchange(bob.public_key())
s2 = bob.exchange(alice.public_key())
print("Alice shared :", s1.hex())
print("Bob   shared :", s2.hex())
print("same secret  :", s1 == s2)
key = HKDF(hashes.SHA256(), 32, None, b"bscs3114 session").derive(s1)
print("AES-256 key  :", key.hex(), " <- derived with HKDF, used for AES-GCM (chapter 3)")
