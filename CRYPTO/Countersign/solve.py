#!/usr/bin/env python3
"""Reference solver for The Countersign.

The channel authenticates each command with

    tag = sum_i K^(i+1) * block_i  +  offset(nonce)   (mod p)

The nonce looks like it provides freshness, and it does stop two identical
commands producing identical tags -- but offset() is keyless and public, so it
is an additive constant the attacker can compute and subtract. Nothing about
the nonce touches K. The authentication key is the same for every command the
channel has ever sent.

Subtract two live records and the offsets go with them:

    (t0 - off0) - (t1 - off1) = sum_i K^(i+1) * (b0_i - b1_i)   (mod p)

which is a polynomial in K with the channel key among its roots. Find the
roots over GF(p), keep the one that reproduces every other record and matches
the commitment in channel.json, then countersign the reserved slot with it.

Records marked `legacy-truncated` are useless here: their tags were cut to 64
bits, so the equation above no longer holds for them and no root satisfies it.

    python3 solve.py                      # finds the challenge files itself
    python3 solve.py --dir path/to/files
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

P = (1 << 127) - 1
BLOCK = 15


def find_files(explicit=None):
    candidates = []
    if explicit:
        candidates.append(explicit)
    candidates += [
        HERE,
        os.path.join(HERE, "countersign"),
        os.path.join(HERE, "..", "dist"),
        os.path.join(HERE, "..", "source", "build", "countersign"),
        os.path.join(HERE, "..", "..", "player", "countersign"),
        os.getcwd(),
        os.path.join(os.getcwd(), "countersign"),
    ]
    seen = []
    for c in candidates:
        full = os.path.abspath(c)
        if full in seen:
            continue
        seen.append(full)
        if os.path.isfile(os.path.join(full, "ledger.json")):
            return full, seen
    return None, seen


# --- the channel, reimplemented so this file stands alone -------------------

def blocks(msg: bytes):
    pad = (-len(msg)) % BLOCK
    m = msg + b"\x00" * pad
    return [int.from_bytes(m[i:i + BLOCK], "big") for i in range(0, len(m), BLOCK)]


def offset(nonce: bytes) -> int:
    return int.from_bytes(
        hashlib.sha256(b"countersign-offset|" + nonce).digest(), "big") % P


def countersign(key: int, nonce: bytes, msg: bytes) -> int:
    acc, k = 0, key % P
    for b in blocks(msg):
        acc = (acc + k * b) % P
        k = k * key % P
    return (acc + offset(nonce)) % P


# --- polynomials over GF(p) -------------------------------------------------
def trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def padd(a, b, p):
    n = max(len(a), len(b))
    return trim([((a[i] if i < len(a) else 0) + (b[i] if i < len(b) else 0)) % p
                 for i in range(n)])


def psub(a, b, p):
    n = max(len(a), len(b))
    return trim([((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % p
                 for i in range(n)])


def pmul(a, b, p):
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % p
    return trim(out)


def pdivmod(a, b, p):
    a = a[:]
    if not b:
        raise ZeroDivisionError
    inv = pow(b[-1], -1, p)
    q = [0] * max(0, len(a) - len(b) + 1)
    while len(a) >= len(b) and a:
        shift = len(a) - len(b)
        c = a[-1] * inv % p
        q[shift] = c
        for i, x in enumerate(b):
            a[shift + i] = (a[shift + i] - c * x) % p
        trim(a)
    return trim(q), a


def pgcd(a, b, p):
    a, b = trim(a[:]), trim(b[:])
    while b:
        a, b = b, pdivmod(a, b, p)[1]
    if a:
        inv = pow(a[-1], -1, p)
        a = [x * inv % p for x in a]
    return a


def ppowmod(base, e, mod, p):
    """base^e mod (mod, p)."""
    result = [1]
    base = pdivmod(base, mod, p)[1]
    while e:
        if e & 1:
            result = pdivmod(pmul(result, base, p), mod, p)[1]
        base = pdivmod(pmul(base, base, p), mod, p)[1]
        e >>= 1
    return result


def roots(f, p, rng=None):
    """All roots of f in GF(p)."""
    rng = rng or random.Random(0xC0FFEE)
    f = trim(f[:])
    if not f:
        raise ValueError("zero polynomial has every root")

    # Keep only the part that splits into distinct linear factors.
    xp = ppowmod([0, 1], p, f, p)             # x^p mod f
    g = pgcd(psub(xp, [0, 1], p), f, p)       # gcd(x^p - x, f)
    if not g or len(g) == 1:
        return []

    out = []

    def split(h):
        if len(h) == 1:
            return
        if len(h) == 2:                        # linear: a + bx
            out.append((-h[0]) * pow(h[1], -1, p) % p)
            return
        while True:
            r = [rng.randrange(p), 1]
            t = ppowmod(r, (p - 1) // 2, h, p)
            d = pgcd(psub(t, [1], p), h, p)
            if d and 0 < len(d) - 1 < len(h) - 1:
                split(d)
                split(pdivmod(h, d, p)[0])
                return

    split(g)
    return sorted(set(out))


# --- the attack -------------------------------------------------------------

def recover_key(live, commitment):
    """Roots of the difference polynomial, filtered to the real channel key."""
    (n0, m0, t0), (n1, m1, t1) = live[0], live[1]
    b0, b1 = blocks(m0), blocks(m1)
    w = max(len(b0), len(b1))
    b0 += [0] * (w - len(b0))
    b1 += [0] * (w - len(b1))

    const = ((t0 - offset(n0)) - (t1 - offset(n1))) % P
    poly = trim([(-const) % P] + [(b0[i] - b1[i]) % P for i in range(w)])

    cands = roots(poly, P)
    good = []
    for k in cands:
        if not k:
            continue
        if all(countersign(k, n, m) == t for n, m, t in live):
            if hashlib.sha256(b"countersign-key|" + str(k).encode()).hexdigest() == commitment:
                good.append(k)
    return good, cands


def keystream(key: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(key + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir")
    args = ap.parse_args()

    where, looked = find_files(args.dir)
    if where is None:
        print("could not find ledger.json. Looked in:")
        for c in looked:
            print("    %s" % c)
        print("\nPass it explicitly:  solve.py --dir /path/to/countersign")
        return 1

    ledger = json.load(open(os.path.join(where, "ledger.json")))
    channel = json.load(open(os.path.join(where, "channel.json")))

    print("ledger : %s" % os.path.join(where, "ledger.json"))
    by_channel = {}
    for r in ledger["records"]:
        by_channel.setdefault(r["channel"], []).append(r)
    for name, group in sorted(by_channel.items()):
        print("  %-18s %d records" % (name, len(group)))
    print()

    live = [(bytes.fromhex(r["nonce"]), r["command"].encode(), int(r["countersign"]))
            for r in by_channel.get("live", [])]
    if len(live) < 2:
        print("need at least two live records")
        return 1

    print("[1] building the difference polynomial from two live records")
    keys, cands = recover_key(live, channel["key_commitment"])
    print("    polynomial roots over GF(2^127-1) : %d" % len(cands))
    print("    surviving every live record       : %d" % len(keys))
    if len(keys) != 1:
        print("    FAILED: expected exactly one channel key")
        return 1
    key = keys[0]
    print("    channel key = %d" % key)
    print("    matches the commitment in channel.json: True")
    print()

    print("[2] countersigning the reserved slot")
    slot = channel["reserved_slot"]
    nonce = bytes.fromhex(slot["nonce"])
    msg = slot["command"].encode()
    tag = countersign(key, nonce, msg)
    print("    nonce   : %s" % slot["nonce"])
    print("    command : %s" % slot["command"])
    print("    tag     : %d" % tag)
    print()

    print("[3] opening the payload")
    ct = open(os.path.join(where, "payload.enc"), "rb").read()
    fk = hashlib.sha256(b"countersign-payload|" + str(tag).encode()).digest()
    plain = bytes(a ^ b for a, b in zip(ct, keystream(fk, len(ct))))
    flag, csum = plain[:-1], plain[-1]
    if (sum(flag) & 0xFF) != csum:
        print("    checksum mismatch")
        return 1
    print("    FLAG: %s" % flag.decode())
    print()
    print("submit with:")
    print('  python3 submit.py --nonce %s --message "%s" --tag %d'
          % (slot["nonce"], slot["command"], tag))
    return 0


if __name__ == "__main__":
    sys.exit(main())
