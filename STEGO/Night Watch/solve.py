#!/usr/bin/env python3
"""Reference solver for THE NIGHT WATCH.

The standard tools all fire, and all of them lie or hand you a fragment:

    exiftool   -> a decoy flag in the Comment, and the "watch number"
    binwalk    -> an appended ZIP with a decoy flag
    zsteg      -> a decoy flag in the GREEN LSB, and in the RED LSB the spec:

      "the flag is not in a line. blue channel LSB, visited in order
       idx = (a*i + b) mod N, a=100003, b = the watch number in the metadata,
       bits MSB-first; de-xor byte j with SHA256('nightwatch|'+b+'|'+j//32)[j%32];
       header NWS\\x01 + uint16 length confirms b."

So the real payload is in the BLUE LSB but not in reading order -- it is walked
by an affine permutation keyed on b, which is why zsteg (linear scans only) sees
noise. The job is to read the spec, pick b out of the metadata numbers, and
implement the walk. The magic header tells you when b is right, so there is no
guessing.

    python3 solve.py [--image night-watch.png]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

import numpy as np
from PIL import Image

MAGIC = b"NWS\x01"


def find_image(explicit=None):
    cands = ([explicit] if explicit else []) + [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "night-watch.png"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source", "build", "night-watch.png"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "player", "night-watch.png"),
        "night-watch.png",
        os.path.join(os.getcwd(), "night-watch.png"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return None


def keystream(b: int, n: int) -> bytes:
    out = bytearray()
    blk = 0
    while len(out) < n:
        out += hashlib.sha256(b"nightwatch|" + str(b).encode() + b"|" + str(blk).encode()).digest()
        blk += 1
    return bytes(out[:n])


def read_linear(flat, channel, nbits):
    bits = (flat[:nbits, channel] & 1).tolist()
    return bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(nbits // 8))


def read_walk(flat, channel, a, b, N, nbits):
    idx = (a * np.arange(nbits) + b) % N
    bits = (flat[idx, channel] & 1).tolist()
    return bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(nbits // 8))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image")
    args = ap.parse_args()

    path = find_image(args.image)
    if path is None:
        print("could not find night-watch.png; pass --image")
        return 1

    im = Image.open(path)
    meta = dict(im.text) if hasattr(im, "text") else {}
    arr = np.array(im.convert("RGB"))
    flat = arr.reshape(-1, 3)
    N = flat.shape[0]
    print("image  : %s (%d pixels)" % (path, N))

    # 1. the breadcrumb in the red LSB
    red = read_linear(flat, 0, 2048)
    spec = red.split(b"\x00")[0].decode("latin-1", "replace")
    print("\n[1] red-channel LSB breadcrumb:")
    print("    " + spec[:200])

    a_match = re.search(r"a=(\d+)", spec)
    a = int(a_match.group(1)) if a_match else 100003
    print("    -> a = %d" % a)

    # 2. candidate b values: every integer in the tEXt metadata
    nums = []
    for v in meta.values():
        nums += [int(x) for x in re.findall(r"\d+", v)]
    nums = [n for n in dict.fromkeys(nums) if 0 < n < N]
    print("\n[2] metadata integers to try as b: %s" % nums)

    # 3. the magic header picks the right b with no guessing
    print("\n[3] walking the blue LSB for each candidate until the magic appears")
    b = None
    for cand in nums:
        head = read_walk(flat, 2, a, cand, N, 48)
        head = bytes(x ^ y for x, y in zip(head, keystream(cand, 6)))
        if head[:4] == MAGIC:
            b = cand
            length = int.from_bytes(head[4:6], "big")
            print("    b = %d  ->  magic NWS\\x01, payload length %d" % (b, length))
            break
        print("    b = %d  ->  no magic" % cand)
    if b is None:
        print("    FAILED: no candidate produced the magic")
        return 1

    # 4. recover the flag
    total = (6 + length) * 8
    body = read_walk(flat, 2, a, b, N, total)
    body = bytes(x ^ y for x, y in zip(body, keystream(b, 6 + length)))
    flag = body[6:6 + length]
    print("\n[4] FLAG: %s" % flag.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
