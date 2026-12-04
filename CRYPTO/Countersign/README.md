# The Countersign — solution walkthrough


| Field | Details |
|---|---|
| **Category** | `Crypto` |
| **Difficulty** | `Insane` |
| **Points** | `600 pts` |
| **Author** | `darkbyte` |
| **Flag** | `sensei{the_nonce_never_rekeyed}` |

Every command below is runnable and every output is real, captured from the
shipped build.


---

## What the player gets

| file | |
|---|---|
| `countersign.py` | the exact code the controller runs: field, padding, countersign routine, nonce handling |
| `ledger.json` | thirteen captured commands — ten `live`, three `legacy-truncated` |
| `channel.json` | public parameters, a SHA-256 commitment to the channel key, and the reserved slot |
| `payload.enc` | 32 bytes, released by the reserved command |
| `submit.py` | issues a command; also `--check-key` and `--selftest` |
| `legacy/TESTVECTORS.md` | retired self-test material |

The channel key is nowhere in the download, and neither is the flag.

## The construction

```python
def countersign(key, nonce, msg):
    acc, k = 0, key % P
    for b in blocks(msg):
        acc = (acc + k * b) % P
        k = k * key % P
    return (acc + offset(nonce)) % P
```

over `P = 2^127 - 1`, with 15-byte blocks so every block is below the modulus.
It is a Carter–Wegman-shaped polynomial MAC: the message blocks are the
coefficients and the key is the evaluation point.

The interesting line is the last one. `offset(nonce)` is

```python
def offset(nonce):
    return int.from_bytes(
        hashlib.sha256(b"countersign-offset|" + nonce).digest(), "big") % P
```

 **keyless**. Anyone holding `countersign.py` can compute it for any nonce.

## The misdirection, stated plainly

This is the part the challenge is built around, and it is why the surface
reading fails.

A polynomial MAC is only safe when its evaluation key is used **once**. The
usual way to get that is to derive a fresh key per message from a nonce. This
channel has a nonce, refuses to repeat one, and mixes it into every tag — so
it looks like it has done exactly that.

It has not. The nonce is an *additive constant on the output*. It does stop
two identical commands producing identical countersigns, which is what its
author was thinking about. It never touches `key`. The evaluation key is the
same for every command the channel has ever sent, across three seasons.

A solver who goes looking for a repeated nonce finds none and may conclude the
channel is sound. The absence of a repeat is not evidence of anything here;
the relevant repetition is in a value the ledger does not show.

## How the challenge is solved

### Step 1: Cancel the offset

Take two live records. Both offsets are computable, so subtract them off and
then subtract the records from each other:

```text
(t0 - offset(n0)) - (t1 - offset(n1))
      = sum_i K^(i+1) * (b0_i - b1_i)        (mod P)
```

Every quantity on the left is known. The right-hand side is a polynomial in
the unknown key, with coefficients from the block-wise difference of the two
commands.

### Step 2: Root-find over GF(P)

Move the constant across and you have a polynomial of degree equal to the
longer command's block count, whose roots include the channel key. Finding
roots modulo a 127-bit prime is the part with no shortcut:

- compute `gcd(x^P - x, f)` to keep only the factors that split into distinct
  linear terms — this needs modular exponentiation of a polynomial, not an
  integer;
- split that with Cantor–Zassenhaus: pick random `r`, compute
  `gcd(r^((P-1)/2) - 1, h)`, recurse on both halves.

Nothing in the standard library does this. Writing it is most of the work, and
it is why the challenge card says no CAS is needed but a few hundred lines are.

### Step 3: Pick the right root

The polynomial has more roots than one. Keep the candidate that reproduces
**every** live record, then confirm it against the commitment:

```bash
python3 submit.py --check-key 33407000782446890112469737850212346942
```

```text
that is the channel key.
```

On the shipped build the difference polynomial has 2 roots and exactly one
survives.

### Step 4: Forge the reserved slot

With the key, countersigning anything is just running the published function.
`channel.json` names the one slot the controller will act on:

```bash
python3 submit.py --nonce ee09a3b7b710c65af3439252 \
  --message "COMMAND 0000: release the sealed payload to bearer" \
  --tag 50184348435021935454950146855431908237
```

```text
Countersign accepted. Command executed.
sensei{the_nonce_never_rekeyed}
```

`submit.py` holds no key — it cannot, because anything it could check against
would be readable. The payload is encrypted under the reserved slot's own
countersign, so producing that value is simultaneously the proof and the
decryption key. A wrong countersign decrypts to noise and the payload's
checksum rejects it.

## The decoys, and why each one is fair

| decoy | what it lures | why it is fair |
|---|---|---|
| The three `legacy-truncated` records | They look like the weak ones — a 64-bit tag against a 127-bit field is an obvious place to attack. | Truncation destroys the difference identity in step 1, so the polynomial built from them has roots that satisfy nothing. It fails immediately and visibly. The ledger labels the channel and its `note` explains the rev 3 field width. |
| `sensei{wharf_crane_selftest_ok}` and `sensei{countersign_rev3_passthrough}` in `legacy/TESTVECTORS.md` | Submitting a string found in the download. | Both printed under `status UNCONFIRMED`, with the file stating the self-test only ever exercised the truncated path and that `submit.py` does not consult it. |
| Fresh, never-repeated nonces | The surface reading: "nonces are handled correctly, so the MAC is nonce-respecting." | The whole of `offset()` is four lines in the published code and is visibly keyless. Everything needed to see through it is in front of the player. |

Nothing else is decorative. There is no unused field in the ledger, no unused
branch in `submit.py`, and no constant in `countersign.py` that does not
affect the result.

## Fairness review

| requirement | status |
|---|---|
| Flag not in the download | Ciphertext only, under the forged tag; verified by the harness |
| Channel key not in the download | Only a SHA-256 commitment, which is what makes self-checking possible |
| No guessing | `--check-key` answers "am I right?" at the one point where a solver could be unsure |
| Decoys fail loudly | The legacy channel yields roots that satisfy no record; asserted in TEST 3 |
| Unique answer | Exactly one root survives filtering, and the commitment confirms it |
| No external packages | Standard library only, including the root-finding |
| Solvable offline | No service, no network |
| Not claimed AI-proof | See below |

**On AI solvers.** The construction is deliberately not a named attack, so
recall alone does not produce a working path, a pattern-matcher that reaches
for GHASH's forbidden attack has to notice the field is GF(p) and not
GF(2^128), that the padding differs, and that the nonce enters additively
rather than as a rekey. That raises the floor; it does not close the door. A
capable solver, human or otherwise, that reads `countersign.py` carefully will
get there, and the reference solver runs in under a second. **Do not advertise
this as AI-proof.**

## The complete solver

`solve.py` is reproduced in full below, so this document stands on its own. It
needs only the standard library and finds the challenge files itself.

```bash
python3 solve.py
python3 solve.py --dir /path/to/countersign
```

<!-- BEGIN EMBEDDED SOLVER: regenerate with solution/embed_solver.py -->
```python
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
```
<!-- END EMBEDDED SOLVER -->

Expected output:

<!-- BEGIN SOLVER OUTPUT -->
```text
ledger : countersign/ledger.json
  legacy-truncated   3 records
  live               10 records

[1] building the difference polynomial from two live records
    polynomial roots over GF(2^127-1) : 2
    surviving every live record       : 1
    channel key = 33407000782446890112469737850212346942
    matches the commitment in channel.json: True

[2] countersigning the reserved slot
    nonce   : ee09a3b7b710c65af3439252
    command : COMMAND 0000: release the sealed payload to bearer
    tag     : 50184348435021935454950146855431908237

[3] opening the payload
    FLAG: sensei{the_nonce_never_rekeyed}

submit with:
  python3 submit.py --nonce ee09a3b7b710c65af3439252 --message "COMMAND 0000: release the sealed payload to bearer" --tag 50184348435021935454950146855431908237
```
<!-- END SOLVER OUTPUT -->

## Final answer

```text
sensei{the_nonce_never_rekeyed}
```

Channel key: `33407000782446890112469737850212346942`

## Lessons

**A nonce is not a key.** Mixing a per-message value into a MAC's *output* and
deriving a per-message *key* from it are different operations that look alike
in a diagram. One gives you the one-time property a polynomial MAC requires;
the other gives you nothing at all. The code here does the second and reads
like the first.

**Absence of the obvious failure is not evidence of safety.** Every nonce in
three seasons of traffic is unique, and the controller enforces it. That fact
is true, easy to check, and completely irrelevant to whether the channel is
secure. A reviewer who confirmed "no nonce reuse" and signed off would have
been looking at the right concept and the wrong value.

**Polynomial MACs fail catastrophically, not gracefully.** There is no partial
compromise. Two messages under one evaluation key is enough to recover it
outright, and recovery is total: every past tag is explained and every future
one can be forged. Compare a broken block cipher, where an attack might
recover a few bits. Carter–Wegman has no shallow end.

**For real systems.** This is the same failure as GCM nonce reuse, which has
hit TLS stacks, VPN implementations and at least one major cloud SDK. The
defence is not vigilance about nonces; it is construction choice — use an
AEAD that is misuse-resistant, or derive the authentication key from the nonce
with a PRF so that "the nonce was handled correctly" and "the key was fresh"
become the same statement instead of two that can quietly diverge.
>    darkbyte | CYBERSENSEI-EH
