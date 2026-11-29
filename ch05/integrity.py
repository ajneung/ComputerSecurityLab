#!/usr/bin/env python3
"""Error-detection code vs cryptographic hash (BSCS3114 Chapter 5).

  python3 integrity.py show   <file>              print CRC32 and SHA-256
  python3 integrity.py flip   <file> <out>        flip one bit, keeping the SAME CRC32 (collision)
  python3 integrity.py avalanche <file>           flip one bit, show how CRC32 and SHA-256 change
"""
import argparse
import hashlib
import sys
import zlib


def show(path):
    data = open(path, "rb").read()
    print(f"file     : {path}  ({len(data)} bytes)")
    print(f"CRC32    : {zlib.crc32(data) & 0xffffffff:08x}   (error-detection code, 32 bits)")
    print(f"SHA-256  : {hashlib.sha256(data).hexdigest()}   (cryptographic hash, 256 bits)")


def flip_same_crc(path, out):
    """Change the file but keep CRC32 identical. CRC is linear, so flipping bit i of the
    data can be cancelled by flipping known bits of a 4-byte patch appended to the file."""
    data = bytearray(open(path, "rb").read())
    target = zlib.crc32(data) & 0xffffffff
    data[0] ^= 0x01                                   # tamper: flip one bit of the first byte
    # CRC32 is linear, so 4 chosen bytes appended to the data can restore any target value
    data += _crc_patch(bytes(data), target).to_bytes(4, "little")
    open(out, "wb").write(data)
    print(f"original CRC32 : {target:08x}")
    print(f"tampered file  : {out}  ({len(data)} bytes, first byte changed + 4-byte patch)")
    print(f"new CRC32      : {zlib.crc32(data) & 0xffffffff:08x}   <-- same as original!")
    print(f"new SHA-256    : {hashlib.sha256(data).hexdigest()}   <-- different (hash cannot be fooled)")


def _crc_patch(prefix, target):
    """Return the 4 little-endian bytes to append to `prefix` so crc32 == target.
    crc32(prefix ‖ patch) is an affine function of the 32 patch bits, so this is a
    linear system over GF(2) solved with an XOR basis."""
    c0 = zlib.crc32(prefix + bytes(4)) & 0xffffffff
    basis = []                                   # (value, patch) pairs in reduced form
    for b in range(32):
        patch = 1 << b
        val = (zlib.crc32(prefix + patch.to_bytes(4, "little")) & 0xffffffff) ^ c0
        for bval, bpatch in basis:               # reduce against current basis
            if val ^ bval < val:
                val, patch = val ^ bval, patch ^ bpatch
        if val:
            basis.append((val, patch))
            basis.sort(reverse=True)
    want, sol = target ^ c0, 0
    for bval, bpatch in basis:
        if want ^ bval < want:
            want, sol = want ^ bval, sol ^ bpatch
    return sol


def avalanche(path):
    data = bytearray(open(path, "rb").read())
    c1, h1 = zlib.crc32(data) & 0xffffffff, hashlib.sha256(data).digest()
    data[0] ^= 0x01
    c2, h2 = zlib.crc32(data) & 0xffffffff, hashlib.sha256(data).digest()
    hb = sum(bin(a ^ b).count("1") for a, b in zip(h1, h2))
    print(f"flip ONE bit of the first byte:")
    print(f"CRC32   {c1:08x} -> {c2:08x}   ({bin(c1 ^ c2).count('1')} of 32 bits changed)")
    print(f"SHA-256 {h1.hex()[:16]}... -> {h2.hex()[:16]}...   ({hb} of 256 bits changed, ~50%)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["show", "flip", "avalanche"])
    ap.add_argument("file")
    ap.add_argument("out", nargs="?")
    a = ap.parse_args()
    if a.action == "show":
        show(a.file)
    elif a.action == "avalanche":
        avalanche(a.file)
    else:
        if not a.out:
            sys.exit("usage: integrity.py flip <file> <out>")
        flip_same_crc(a.file, a.out)
