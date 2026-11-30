#!/usr/bin/env python3
"""BSCS3114 Chapter 11 - a defender's static-analysis helper (read-only).

  python3 analyze.py hash    <file>            sha256 the file + check the local threat-intel list
  python3 analyze.py strings <file>            printable strings (like the `strings` tool)
  python3 analyze.py ioc     <file>            decode the embedded indicator block -> IoCs (+ your FLAG)

This tool only READS the sample - it never executes it. The whole point of static
analysis is to learn what a sample would do without ever running it.
"""
import sys, re, json, base64, hashlib

INTEL = "intel/known_bad.sha256"


def _read(path):
    return open(path, "rb").read()


def hash_(path):
    h = hashlib.sha256(_read(path)).hexdigest()
    print("sha256:", h)
    try:
        for line in open(INTEL):
            bad, name = line.split()
            if bad == h:
                print(f"[!] MATCH in threat intel -> known bad: {name}")
                return
    except FileNotFoundError:
        pass
    print("[ ] not found in local threat intel")


def strings_(path, minlen=4):
    data = _read(path)
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        print(m.group().decode("latin-1"))


def ioc(path):
    data = _read(path).decode("latin-1")
    m = re.search(r"indicator\.cfg=([A-Za-z0-9+/=]+)", data)
    if not m:
        sys.exit("no indicator block found")
    cfg = json.loads(base64.b64decode(m.group(1)))
    print("recovered indicators (static analysis - sample never run):")
    for k, v in cfg.items():
        if k == "flag":
            continue
        print(f"  {k:18}: {v}")
    print("  FLAG              :", cfg["flag"])


def main():
    a = sys.argv[1:]
    try:
        {"hash": hash_, "strings": strings_, "ioc": ioc}[a[0]](*a[1:])
    except (KeyError, TypeError, IndexError):
        print(__doc__); sys.exit(2)


if __name__ == "__main__":
    main()
