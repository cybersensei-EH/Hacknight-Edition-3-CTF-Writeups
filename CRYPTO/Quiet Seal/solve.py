#!/usr/bin/env python3
"""Reference solver for The Quiet Seal.

The notary's nonce source is a linear congruential generator:

    k_{i+1} = a*k_i + c  (mod N)

with a, c and the seed all secret. Each signature pins its own nonce to an
affine function of the private key,

    k_i = s_i^-1 * (H(m_i) + d*r_i)  =  u_i + v_i*d   (mod N)

so consecutive differences cancel the additive constant c:

    K_2 - K_1 = a (K_1 - K_0)        K_3 - K_2 = a (K_2 - K_1)

Equating the two expressions for a cancels it as well, and what is left is a
single quadratic in d:

    (K_2 - K_1)^2 = (K_3 - K_2)(K_1 - K_0)

Four consecutive seals from the same device are therefore enough. Solve the
quadratic modulo N, keep the root whose public point matches, decrypt.

    python3 solve.py                      # finds the challenge files itself
    python3 solve.py --dir path/to/files  # or point it at them
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def find_files(explicit=None):
    """Locate transcript.json and seal.enc without assuming a layout."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    candidates += [
        HERE,                                                    # beside the solver
        os.path.join(HERE, "quiet-seal"),
        os.path.join(HERE, "..", "dist"),                            # repo layout
        os.path.join(HERE, "..", "source", "build", "quiet-seal"),   # submission layout
        os.path.join(HERE, "..", "..", "player", "quiet-seal"),      # unpacked attachment
        os.getcwd(),
        os.path.join(os.getcwd(), "quiet-seal"),
    ]
    seen = []
    for c in candidates:
        full = os.path.abspath(c)
        if full in seen:
            continue
        seen.append(full)
        if os.path.isfile(os.path.join(full, "transcript.json")):
            return full, seen
    return None, seen


# --- the scheme, reimplemented so this file stands alone --------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def pt_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * x1 * x1 % P * pow(2 * y1 % P, -1, P) % P
    else:
        lam = (y2 - y1) % P * pow((x2 - x1) % P, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def pt_mul(k, pt=G):
    r, a = None, pt
    while k:
        if k & 1:
            r = pt_add(r, a)
        a = pt_add(a, a)
        k >>= 1
    return r


def H(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big") % N


# --- modular square roots and the quadratic ---------------------------------

def tonelli(n, p):
    n %= p
    if n == 0:
        return [0]
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        r = pow(n, (p + 1) // 4, p)
        return [r, p - r]
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2; s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, b * b % p
        t = t * c % p
        r = r * b % p
    return [r, p - r]


def solve_quadratic(A, B, C, p):
    A, B, C = A % p, B % p, C % p
    if A == 0:
        return [] if B == 0 else [(-C) * pow(B, -1, p) % p]
    disc = (B * B - 4 * A * C) % p
    roots = tonelli(disc, p)
    if roots is None:
        return []
    inv2a = pow(2 * A, -1, p)
    return sorted({((-B + r) * inv2a) % p for r in roots})


def recover(window, Q):
    """Four consecutive seals from one device -> the private key, or None."""
    u, v = [], []
    for s in window:
        si = pow(int(s["s"], 16), -1, N)
        u.append(H(s["document"].encode()) * si % N)
        v.append(int(s["r"], 16) * si % N)

    A_, B_ = (u[2] - u[1]) % N, (v[2] - v[1]) % N
    C_, D_ = (u[3] - u[2]) % N, (v[3] - v[2]) % N
    E_, F_ = (u[1] - u[0]) % N, (v[1] - v[0]) % N

    qa = (B_ * B_ - D_ * F_) % N
    qb = (2 * A_ * B_ - C_ * F_ - D_ * E_) % N
    qc = (A_ * A_ - C_ * E_) % N

    roots = solve_quadratic(qa, qb, qc, N)
    for cand in roots:
        if cand and pt_mul(cand) == Q:
            return cand, roots
    return None, roots


def keystream(key: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(key + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="directory holding transcript.json and seal.enc")
    args = ap.parse_args()

    where, looked = find_files(args.dir)
    if where is None:
        print("could not find transcript.json. Looked in:")
        for c in looked:
            print("    %s" % c)
        print("\nPass it explicitly:  solve.py --dir /path/to/quiet-seal")
        return 1

    transcript = json.load(open(os.path.join(where, "transcript.json")))
    Q = (int(transcript["public_key"]["x"], 16),
         int(transcript["public_key"]["y"], 16))
    seals = transcript["seals"]

    print("transcript : %s" % os.path.join(where, "transcript.json"))
    devices = {}
    for s in seals:
        devices.setdefault(s["device"], []).append(s)
    for name, group in devices.items():
        print("  %-12s %d seals (deeds %d-%d)"
              % (name, len(group), group[0]["id"], group[-1]["id"]))
    print()

    print("[1] trying each device's seals in issue order")
    d = None
    for name, group in devices.items():
        if len(group) < 4:
            print("    %-12s only %d seals, need 4" % (name, len(group)))
            continue
        cand, roots = recover(group[:4], Q)
        if cand is None:
            print("    %-12s %d root(s), none matches the public key"
                  % (name, len(roots)))
            continue
        print("    %-12s recovered the key" % name)
        d = cand
        break

    if d is None:
        print("    FAILED: no device yielded the key")
        return 1

    print()
    print("[2] private key")
    print("    d = %064x" % d)
    print("    d*G matches the notary's public point: %s" % (pt_mul(d) == Q))
    print()

    print("[3] opening the sealed envelope")
    ct_path = os.path.join(where, "seal.enc")
    if not os.path.isfile(ct_path):
        print("    seal.enc not found beside the transcript")
        return 1
    ct = open(ct_path, "rb").read()
    key = hashlib.sha256(b"quiet-seal|" + d.to_bytes(32, "big")).digest()
    plain = bytes(x ^ y for x, y in zip(ct, keystream(key, len(ct))))
    flag, csum = plain[:-1], plain[-1]
    if (sum(flag) & 0xFF) != csum:
        print("    checksum mismatch")
        return 1
    print("    FLAG: %s" % flag.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
