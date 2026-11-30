#!/usr/bin/env python3
"""BSCS3114 Chapter 10 - a tiny log detector / SOC helper.

  python3 detect.py bruteforce logs/auth.log         # rank source IPs by failed logins,
                                                      # flag any that then SUCCEEDED
  python3 detect.py timeline <ip> logs/auth.log logs/access.log   # everything that IP did
  python3 detect.py ioc <ip>                          # confirm the attacker -> your FLAG

This is what a signature/anomaly rule does by hand: count, correlate, decide.
"""
import sys, re
from collections import defaultdict

FAIL = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")
OKAY = re.compile(r"Accepted password for .* from (\d+\.\d+\.\d+\.\d+)")
THRESH = 10


def bruteforce(path):
    fails = defaultdict(int)
    succeeded = set()
    for line in open(path):
        m = FAIL.search(line)
        if m:
            fails[m.group(1)] += 1
        m = OKAY.search(line)
        if m:
            succeeded.add(m.group(1))
    print(f"{'SRC IP':<18} {'FAILED':>7}  VERDICT")
    for ip, n in sorted(fails.items(), key=lambda kv: -kv[1]):
        if n >= THRESH and ip in succeeded:
            verdict = "*** BRUTE-FORCE THEN SUCCESS - COMPROMISED ***"
        elif n >= THRESH:
            verdict = "brute-force attempt (no success)"
        else:
            verdict = "noise"
        print(f"{ip:<18} {n:>7}  {verdict}")


def timeline(ip, *paths):
    rows = []
    for p in paths:
        for line in open(p):
            if ip in line:
                rows.append(line.rstrip("\n"))
    for line in rows:
        print(line)
    print(f"\n[{ip}] {len(rows)} events across {len(paths)} logs")


def ioc(ip):
    try:
        want, flag = open("work/.answers").read().split()
    except FileNotFoundError:
        sys.exit("run ./setup.sh first")
    if ip == want:
        print(f"[+] Confirmed - {ip} is the intruder (brute-forced SSH, then SQLi + /admin).")
        print("    FLAG:", flag)
    else:
        print(f"[-] {ip} is not the attacker. Re-check: which IP failed many times then succeeded?")
        sys.exit(1)


def main():
    a = sys.argv[1:]
    try:
        {"bruteforce": bruteforce, "timeline": timeline, "ioc": ioc}[a[0]](*a[1:])
    except (KeyError, TypeError, IndexError):
        print(__doc__); sys.exit(2)


if __name__ == "__main__":
    main()
