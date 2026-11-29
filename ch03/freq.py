#!/usr/bin/env python3
"""Letter-frequency analysis for classical ciphers (BSCS3114 Chapter 3).

  python3 freq.py work/memo.enc.txt              show the letter histogram
  python3 freq.py work/memo.enc.txt --shift 7    decrypt a shift (Caesar) cipher with key 7
"""
import argparse
import string
from collections import Counter

# relative frequency of letters in English text (%)
ENGLISH = {"E": 12.7, "T": 9.1, "A": 8.2, "O": 7.5, "I": 7.0, "N": 6.7, "S": 6.3, "H": 6.1, "R": 6.0,
           "D": 4.3, "L": 4.0, "C": 2.8, "U": 2.8, "M": 2.4, "W": 2.4, "F": 2.2, "G": 2.0, "Y": 2.0,
           "P": 1.9, "B": 1.5, "V": 1.0, "K": 0.8, "J": 0.15, "X": 0.15, "Q": 0.1, "Z": 0.07}


def histogram(text):
    letters = [c for c in text.upper() if c in string.ascii_uppercase]
    cnt = Counter(letters)
    total = len(letters)
    print(f"letters: {total}")
    print(" ch  count    %   ciphertext                       | English")
    ranks = sorted(ENGLISH, key=ENGLISH.get, reverse=True)
    for i, (ch, n) in enumerate(cnt.most_common(10)):
        pct = 100 * n / total
        eng = ranks[i]
        print(f"  {ch} {n:6d} {pct:5.1f}   {'#' * int(pct * 2):<32} | {eng} {ENGLISH[eng]:4.1f}")
    top = cnt.most_common(1)[0][0]
    guess = (ord(top) - ord("E")) % 26
    print(f"\nmost frequent letter = {top}.  If {top} is really E, the shift is {guess}  ->  try: --shift {guess}")


def shift_decrypt(text, k):
    return "".join(chr((ord(c) - 65 - k) % 26 + 65) if "A" <= c <= "Z" else c for c in text.upper())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--shift", type=int)
    a = ap.parse_args()
    data = open(a.file).read()
    if a.shift is None:
        histogram(data)
    else:
        print(shift_decrypt(data, a.shift))
