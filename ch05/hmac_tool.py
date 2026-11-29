#!/usr/bin/env python3
"""HMAC: detect tampering with a shared key (BSCS3114 Chapter 5).

  python3 hmac_tool.py verify <file> <key>     check the hmac-sha256 line in the file
  python3 hmac_tool.py sign   <file> <key>     print the hmac-sha256 of the body
The file body is every line except the final 'hmac-sha256: ...' line.
"""
import argparse
import hashlib
import hmac
import sys


def split(path):
    lines = open(path).read().splitlines()
    body, tag = [], None
    for ln in lines:
        if ln.startswith("hmac-sha256:"):
            tag = ln.split(":", 1)[1].strip()
        else:
            body.append(ln)
    return ("\n".join(body) + "\n"), tag


def mac(body, key):
    return hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["verify", "sign"])
    ap.add_argument("file")
    ap.add_argument("key")
    a = ap.parse_args()
    body, tag = split(a.file)
    got = mac(body, a.key)
    if a.action == "sign":
        print(got)
    else:
        print("stored HMAC   :", tag)
        print("computed HMAC :", got)
        if tag and hmac.compare_digest(got, tag):
            print("result        : VALID - the invoice was not modified")
        else:
            print("result        : INVALID - wrong key or the invoice was modified")
            sys.exit(1)
