# The Quiet Seal


| Field | Details |
|---|---|
| **Category** | `Crypto` |
| **Difficulty** | `Hard` |
| **Points** | `450 pts` |
| **Author** | `darkbyte` |
| **Flag** | `sensei{the_seal_was_never_random}` |

Every command below is runnable and every output is real, captured from the
shipped build.


## What the player gets

A zip with four files and no server:

| file | |
|---|---|
| `transcript.json` | the notary's public key and sixteen sealed deeds, in issue order |
| `seal.py` | the exact signing code — curve, hash, signing routine, nonce source |
| `seal.enc` | 34 bytes, openable only with the private key |
| `unlock.py` | checks a candidate key against the public point and opens the envelope |

```text
curve  : secp256k1 | hash: sha256 | scheme: ECDSA
pubkey x: f23bcac70a809f941b94288d8e4f98721bfd143998b5bd721ab5a322bef86e0c
note   : Seals are listed in issue order. notary-01 was retired after deed 0012
         and replaced by notary-02, which is fitted with the hardware entropy
         source the original was specified to have.
```

All sixteen seals are genuine ECDSA signatures that verify against the
published public key. There is nothing malformed to spot and nothing hidden in
the encoding.

## Where it goes wrong

`seal.py` publishes the nonce source in full:

```python
class SealGenerator:
    """A hardware RNG was specified. What was fitted is a counter in a loop:
    each seal advances the register once, in step, for the life of the device.

        k_{i+1} = (a * k_i + c) mod N
    """
    def __init__(self, a, c, k0):
        self._a, self._c, self._k = a % N, c % N, k0 % N

    def next(self):
        k = self._k
        self._k = (self._a * self._k + self._c) % N
        return k or 1
```

So the nonces are a linear congruential sequence. The three constants `a`, `c`
and `k0` are not in the file — they are set at calibration and held in the
signing module.

This is deliberately **not** the textbook exercise. With a repeated nonce, one
subtraction gives the key. Here nothing repeats, and there are three unknowns
on top of the key. The work is getting rid of them.

## The distractor, and why it is fair

Four of the sixteen seals come from `notary-02`, the replacement unit, which
has the entropy source the original was supposed to have. Its nonces satisfy
no relation at all.

The register labels every deed with its device and states plainly, in its own
`note` field, that the second unit was the fixed one. A solver that ignores
the labels and feeds mixed seals into the attack gets a quadratic whose roots
fail the public-key check — so it fails loudly and immediately rather than
returning a plausible wrong key. Nothing is lost but a minute.

## How the challenge is solved

This is the intended solution, start to finish.

### Step 1: Turn each signature into a statement about the key

ECDSA defines

```text
s = k^-1 (h + d·r)   (mod N)
```

Rearranged for the nonce, with everything but `d` known from the transcript:

```text
k = s^-1·h + s^-1·r·d  =  u + v·d      u = h/s,  v = r/s   (mod N)
```

Every seal therefore gives you its own nonce as an **affine function of the
private key**. You cannot evaluate it — you do not know `d` — but you can do
algebra with it.

### Step 2: Use the generator to relate consecutive nonces

For seals issued back to back by the same device:

```text
k_1 = a·k_0 + c
k_2 = a·k_1 + c
k_3 = a·k_2 + c
```

Subtracting adjacent pairs removes the increment:

```text
k_2 - k_1 = a (k_1 - k_0)
k_3 - k_2 = a (k_2 - k_1)
```

### Step 3: Remove the multiplier too

Both lines are expressions for the same `a`. Equating them — or just
cross-multiplying — removes it:

```text
(k_2 - k_1)² = (k_3 - k_2)(k_1 - k_0)
```

Three unknowns are now gone and only `d` remains, inside the `k`'s.

### Step 4: Expand into a quadratic

Substituting `k_i = u_i + v_i·d` and writing the differences as

```text
A = u_2 - u_1    B = v_2 - v_1          (k_2 - k_1 = A + B·d)
C = u_3 - u_2    D = v_3 - v_2          (k_3 - k_2 = C + D·d)
E = u_1 - u_0    F = v_1 - v_0          (k_1 - k_0 = E + F·d)
```

gives `(A + B·d)² = (C + D·d)(E + F·d)`, which is

```text
(B² - D·F)·d²  +  (2AB - C·F - D·E)·d  +  (A² - C·E)  =  0    (mod N)
```

One quadratic, one unknown, four signatures.

### Step 5: Solve it modulo N

The usual formula works modulo a prime, with a modular square root in place of
the real one. `N` for secp256k1 is prime and `N ≡ 1 (mod 4)`, so the easy
`x^((p+1)/4)` shortcut does not apply and you need Tonelli-Shanks proper.

That yields at most two candidates. Multiply each by the generator and keep the
one whose point is the notary's published public key — no ambiguity, and it
doubles as a free check that the whole derivation was right.

### Step 6: Open the envelope

```bash
python3 unlock.py a2c33b7ad753d24989db4e028db992509b0f7514748b3a5f4cc1057e4a192509
```

```text
Seal verified. The notary's key is yours.
sensei{the_seal_was_never_random}
```

A wrong key never gets that far:

```text
that key does not match the notary's public point.
```

## The complete solver

`solve.py` is reproduced in full below, so this document stands on its own. It
uses only the Python standard library — no sage, no fpylll, no lattice
reduction — and finds the challenge files whether it is run from the package,
from beside them, or from anywhere else with `--dir`.

```bash
python3 solve.py
python3 solve.py --dir /path/to/quiet-seal
```

<!-- BEGIN EMBEDDED SOLVER: regenerate with solution/embed_solver.py -->
```python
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
```
<!-- END EMBEDDED SOLVER -->

Expected output:

<!-- BEGIN SOLVER OUTPUT -->
```text
transcript : quiet-seal/transcript.json
  notary-01    12 seals (deeds 1-12)
  notary-02    4 seals (deeds 13-16)

[1] trying each device's seals in issue order
    notary-01    recovered the key

[2] private key
    d = a2c33b7ad753d24989db4e028db992509b0f7514748b3a5f4cc1057e4a192509
    d*G matches the notary's public point: True

[3] opening the sealed envelope
    FLAG: sensei{the_seal_was_never_random}
```
<!-- END SOLVER OUTPUT -->

## Final answer

```text
sensei{the_seal_was_never_random}
```

Private key: `a2c33b7ad753d24989db4e028db992509b0f7514748b3a5f4cc1057e4a192509`

## Lessons

**A signature is a linear equation about the key, and the nonce is the only
thing hiding it.** ECDSA's security rests entirely on that nonce being
unpredictable and never reused. Any structure in it — repetition, bias,
derivation from a counter — converts signatures into simultaneous equations.
The scheme is not broken here; its one input assumption is.

**Secret parameters are not the same as secret randomness.** The generator's
multiplier, increment and seed were all unknown to the attacker, and it made
no difference: three unknowns were eliminated by algebra in three lines. A
PRNG whose *parameters* are secret is still deterministic, and determinism is
what the attack eats. Keeping the constants confidential bought nothing.

**The dangerous flaws are the ones that produce correct output.** Every seal
this notary issued verifies. Eleven years of deeds, no disputes, no errors,
nothing to notice. A nonce generator that returns the same value twice is
caught quickly; one that returns a perfectly valid sequence is caught when
someone does the algebra.

**Substitution beats brute force.** The key is 256 bits and no amount of
searching will find it. What finds it is noticing that two expressions for the
same multiplier can be set equal to one another. Unknowns that appear in more
than one relation are not really unknowns.

**For real systems.** This is not a museum piece. Nonce generation failures
have cost real keys: the PS3's fixed `k`, Android wallets whose `SecureRandom`
repeated, and hardware wallets with low-entropy counters. The defence is
standard and cheap: RFC 6979 derives the nonce deterministically from the
message and the key, so there is no generator to get wrong. If a signing
device will not tell you how its nonces are produced, assume this.

>    darkbyte | CYBERSENSEI-EH

