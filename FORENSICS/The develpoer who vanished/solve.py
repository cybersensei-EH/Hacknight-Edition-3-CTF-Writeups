#!/usr/bin/env python3
"""
Challenge : The Developer Who Vanished (3-stage chain)
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : Forensics (stego -> git forensics -> crypto)
Author    : @steve

Solves all three stages end to end:
  1. LSB stego in last_post.png      -> flag 1 + bundle path
  2. Hidden branch / deleted file    -> flag 2 + decryption instructions
  3. Annotated tag note, reversed    -> passphrase -> openssl -> flag 3

Needs Pillow, git and openssl. Stage 1 gives a path; the bundle is fetched
from that path on your challenge instance.

Usage: python3 solve.py --host 127.0.0.1 --port 8080 [--png last_post.png]
       python3 solve.py --bundle journal.bundle         # offline, local bundle
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

from PIL import Image

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
ap.add_argument("--png", default="../dist/last_post.png")
ap.add_argument("--bundle", help="use a local journal.bundle instead of the instance")
ARGS = ap.parse_args()
PNG, BUNDLE = ARGS.png, ARGS.bundle
FLAG_RE = re.compile(r"sensei\{[^}]+\}")


def git(repo, *args, binary=False):
    out = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout
    return out if binary else out.decode()


def stage1():
    """Read bit 0 of R, G, B for each pixel, row by row, until a NUL byte."""
    im = Image.open(PNG).convert("RGB")
    bits, data = [], bytearray()
    for y in range(im.height):
        for x in range(im.width):
            bits += [c & 1 for c in im.getpixel((x, y))]
        while len(bits) >= 8:
            byte = int("".join(map(str, bits[:8])), 2)
            bits = bits[8:]
            if byte == 0:
                msg = data.decode()
                print(f"[*] Stage 1 hidden message: {msg}")
                print(f"[+] Flag 1: {FLAG_RE.search(msg).group()}")
                return re.search(r"next:\s*(\S+)", msg).group(1)   # '/drop/journal.bundle'
            data.append(byte)
    sys.exit("[-] No terminator found")


def stage2(path, work):
    bundle = BUNDLE
    if bundle is None:
        bundle = os.path.join(work, "journal.bundle")
        url = f"http://{ARGS.host}:{ARGS.port}{path}"
        print(f"[*] Downloading {url}")
        urllib.request.urlretrieve(url, bundle)

    repo = os.path.join(work, "journal")
    subprocess.run(["git", "clone", "-q", bundle, repo], check=True)
    print("[*] All commits:\n" + git(repo, "log", "--all", "--oneline"))

    # The deleted files still exist in the commit before the deletion.
    plan = git(repo, "show", "origin/wip/escape~1:plan.md")
    print(f"[+] Flag 2: {FLAG_RE.search(plan).group()}")
    return repo


def stage3(repo, work):
    # Annotated tag messages are where release notes live.
    notes = git(repo, "tag", "-n9")
    reversed_note = re.search(r"forget:\s*(\S+)\)", notes).group(1)
    passphrase = reversed_note[::-1]
    print(f"[*] Tag note {reversed_note} reversed -> {passphrase}")

    enc = os.path.join(work, "final.enc")
    with open(enc, "wb") as f:
        f.write(git(repo, "show", "origin/wip/escape~1:final.enc", binary=True))

    plain = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-in", enc, "-pass", f"pass:{passphrase}"],
        capture_output=True, text=True, check=True).stdout
    print(f"[+] Flag 3: {FLAG_RE.search(plain).group()}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        path = stage1()
        repo = stage2(path, work)
        stage3(repo, work)
