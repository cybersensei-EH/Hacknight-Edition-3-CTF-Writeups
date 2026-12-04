#!/usr/bin/env python3
"""
Challenge : Hidden in the PDF
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : Forensics
Author    : @steve

Extracts every text object from the PDF (visible or not) and prints the
strings that match the flag format. Needs `pdftotext` (poppler-utils).

Usage: python3 solve.py [path/to/Safitech_Company_Profile_2026.pdf]
"""

import re
import subprocess
import sys

PDF = sys.argv[1] if len(sys.argv) > 1 else "../dist/Safitech_Company_Profile_2026.pdf"
FLAG_RE = re.compile(r"sensei\{[^}]+\}")


def solve():
    # pdftotext ignores colour, so white-on-white text comes out like any other text.
    text = subprocess.run(["pdftotext", PDF, "-"], capture_output=True, text=True, check=True).stdout

    candidates = FLAG_RE.findall(text)
    for c in candidates:
        print(f"[*] Found: {c}")

    # The visible grey 'Internal ref' line is a decoy that tells you to look closer.
    real = [c for c in candidates if "l00k_cl0s3r" not in c]
    print(f"[+] Flag: {real[0]}")


if __name__ == "__main__":
    solve()
