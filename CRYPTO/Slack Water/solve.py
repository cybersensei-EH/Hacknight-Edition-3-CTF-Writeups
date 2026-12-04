#!/usr/bin/env python3
"""Reference solver for Slack Water.

The station's engineers hardened the wrong number.

Their commissioning note is true: (p-1)/2 is prime, and that would matter if
the group were GF(p)*. It is not. The tide conic x^2 - D*y^2 = 1 is the
norm-one torus of GF(p^2), and when D is a quadratic NON-residue its order is
p+1, not p-1. Here p+1 is a product of primes no larger than 181, so the
discrete log falls to Pohlig-Hellman.

You do not have to know any of that to find it. Take the generator, compose
it with itself p-1 times, and observe that you do not land on the identity.
Do it again with p+1 and you do. The group has told you its own order.

    python3 solve.py [--dir path/to/slack-water]
"""
from __future__ import annotations

import argparse, hashlib, json, math, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def find_files(explicit=None):
    cands = ([explicit] if explicit else []) + [
        HERE, os.path.join(HERE, "slack-water"),
        os.path.join(HERE, "..", "dist"),
        os.path.join(HERE, "..", "source", "build", "slack-water"),
        os.path.join(HERE, "..", "..", "player", "slack-water"),
        os.getcwd(), os.path.join(os.getcwd(), "slack-water"),
    ]
    seen = []
    for c in cands:
        f = os.path.abspath(c)
        if f in seen:
            continue
        seen.append(f)
        if os.path.isfile(os.path.join(f, "station.json")):
            return f, seen
    return None, seen


def compose(P1, P2, p, D):
    x1, y1 = P1; x2, y2 = P2
    return ((x1 * x2 + D * y1 * y2) % p, (x1 * y2 + x2 * y1) % p)


def repeat(P, n, p, D):
    R = (1, 0)
    if n < 0:
        P, n = (P[0] % p, (-P[1]) % p), -n
    while n:
        if n & 1:
            R = compose(R, P, p, D)
        P = compose(P, P, p, D)
        n >>= 1
    return R


def factorise_smooth(n, bound=100000):
    f = {}
    d = 2
    while d * d <= n and d <= bound:
        while n % d == 0:
            f[d] = f.get(d, 0) + 1
            n //= d
        d += 1
    if n > 1:
        f[n] = f.get(n, 0) + 1
    return f


def bsgs(g, h, order, p, D):
    m = math.isqrt(order) + 1
    tbl = {}
    cur = (1, 0)
    for j in range(m):
        tbl.setdefault(cur, j)
        cur = compose(cur, g, p, D)
    step = repeat((g[0] % p, (-g[1]) % p), m, p, D)
    cur = h
    for i in range(m + 1):
        if cur in tbl:
            return i * m + tbl[cur]
        cur = compose(cur, step, p, D)
    return None


def crt(rs, ms):
    x, M = 0, 1
    for r, m in zip(rs, ms):
        x += M * ((r - x) * pow(M % m, -1, m) % m)
        M *= m
    return x % M


def pohlig_hellman(G, H, order, fac, p, D):
    rs, ms = [], []
    for q, e in sorted(fac.items()):
        mod = q ** e
        cof = order // mod
        g = repeat(G, cof, p, D)
        h = repeat(H, cof, p, D)
        gq = repeat(g, mod // q, p, D)
        x = 0
        for k in range(e):
            gx_inv = repeat(repeat(g, x, p, D), -1, p, D)
            hk = repeat(compose(h, gx_inv, p, D), mod // q ** (k + 1), p, D)
            d = bsgs(gq, hk, q, p, D)
            if d is None:
                return None
            x += d * q ** k
        rs.append(x % mod); ms.append(mod)
    return crt(rs, ms)


def keystream(key, n):
    out = bytearray(); ctr = 0
    while len(out) < n:
        out += hashlib.sha256(key + ctr.to_bytes(4, "big")).digest(); ctr += 1
    return bytes(out[:n])


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--dir")
    args = ap.parse_args()
    where, looked = find_files(args.dir)
    if where is None:
        print("could not find station.json. Looked in:")
        for c in looked:
            print("    %s" % c)
        return 1

    st = json.load(open(os.path.join(where, "station.json")))
    p, D = int(st["p"]), st["D"]
    G = (int(st["generator"]["x"]), int(st["generator"]["y"]))
    A = (int(st["station_public"]["x"]), int(st["station_public"]["y"]))
    B = (int(st["buoy_public"]["x"]), int(st["buoy_public"]["y"]))

    print("station : %s" % os.path.join(where, "station.json"))
    print("p is %d bits, D = %d" % (p.bit_length(), D))
    print()

    print("[1] asking the group for its own order")
    is_res = pow(D, (p - 1) // 2, p) == 1
    print("    D is a quadratic %s mod p" % ("residue" if is_res else "NON-residue"))
    print("    G composed p-1 times == identity : %s" % (repeat(G, p - 1, p, D) == (1, 0)))
    print("    G composed p+1 times == identity : %s" % (repeat(G, p + 1, p, D) == (1, 0)))
    order = p + 1 if repeat(G, p + 1, p, D) == (1, 0) else p - 1
    print("    -> the group has order p%s" % ("+1" if order == p + 1 else "-1"))
    print()

    print("[2] factoring that order")
    fac = factorise_smooth(order)
    big = max(fac)
    print("    %d distinct primes, largest %d" % (len(fac), big))
    if big > 10 ** 7:
        print("    largest factor is too big for this approach")
        return 1
    print()

    print("[3] Pohlig-Hellman on the station's harmonic")
    a = pohlig_hellman(G, A, order, fac, p, D)
    if a is None or repeat(G, a, p, D) != A:
        print("    FAILED"); return 1
    print("    a = %d" % a)
    print("    G^a reproduces the station's public point: True")
    print()

    print("[4] opening the session")
    shared = repeat(B, a, p, D)
    key = hashlib.sha256(b"slack-water|" + str(shared[0]).encode()
                         + b"|" + str(shared[1]).encode()).digest()
    ct = open(os.path.join(where, "lock.enc"), "rb").read()
    plain = bytes(x ^ y for x, y in zip(ct, keystream(key, len(ct))))
    flag, csum = plain[:-1], plain[-1]
    if (sum(flag) & 0xFF) != csum:
        print("    checksum mismatch"); return 1
    print("    FLAG: %s" % flag.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
