# Slack Water

| Field | Details |
|---|---|
| **Category** | `Crypto` |
| **Difficulty** | `Insane` |
| **Points** | `650 pts` |
| **Author** | `darkbyte` |
| **Flag** | `sensei{the_conic_keeps_p_plus_one}` |


Every command below is runnable and every output is real, captured from the
shipped build.

## What the player gets

| file | |
|---|---|
| `tide.py` | the composition law, exactly as both ends run it |
| `station.json` | p, D, the generator, both public harmonics, the commissioning note |
| `lock.enc` | 35 bytes — the sealed session |
| `unlock.py` | checks a candidate harmonic against the public point, then opens the session |
| `legacy/station-3.json` | the decommissioned station's parameters |
| `legacy/CALIBRATION.md` | its retired acceptance report |

## The construction

A Diffie–Hellman, but not on a curve or in a field's multiplicative group. The
group is the **Pell conic**

```text
x^2 - D*y^2 = 1   (mod p)
```

with

```python
def compose(P1, P2, p, D):
    x1, y1 = P1
    x2, y2 = P2
    return ((x1*x2 + D*y1*y2) % p, (x1*y2 + x2*y1) % p)
```

identity `(1,0)`, inverse `(x, -y)`. Station and buoy each hold a private
harmonic, publish `G` composed with itself that many times, and the session
key is the usual shared point.

Everything is published. `p` is 255 bits, both harmonics are 254 bits, and
there is no brute force here.

## The whole challenge, in one paragraph

That composition law is multiplication of `x + y√D` in `GF(p^2)`, restricted
to norm one. So the conic group is the **norm-one torus** of `GF(p^2)`, and
its order depends on `D`:

- if `D` is a quadratic **residue**, √D lives in `GF(p)`, the torus splits,
  and the group is isomorphic to `GF(p)*` — order **p − 1**;
- if `D` is a **non-residue**, it does not split, and the order is **p + 1**.

Here `D = 2` and 2 is a non-residue mod this p. The group has order `p+1`.
And `p+1` was chosen to be a product of primes no larger than **181**, so
Pohlig–Hellman dismantles the discrete log in well under a second.

Meanwhile `(p−1)/2` is prime. Anyone who assumes the group is `GF(p)*` is
staring at a genuine 254-bit discrete log.

## The misdirection, and why it is fair

`station.json` carries the engineers' commissioning note:

> The prime was chosen so that (p−1)/2 is itself prime. That removes the
> small-subgroup shortcuts that cost the Pellgate station its lock in '19, and
> it is the reason this prime and no other was adopted.

**Every word of that is true.** `(p−1)/2` really is prime; the harness asserts
it. The note is not a lie, nothing is mislabelled, and no value in the
attachment is false.

It is simply the wrong number. The engineers hardened `p−1` — which is what
you harden in `GF(p)*` — while working in a group of order `p+1`. They
secured a group they were not using. The challenge is the gap between a
competent reader's assumption and a fact the object will state plainly the
moment anyone asks it.

This is why the player README says that if they are writing hundreds of lines
they should look at the object again. There is almost no code in the solution.

## How the challenge is solved

### Step 1: Ask the group for its order

You do not need to know what a norm-one torus is. You need to stop assuming
and measure. Two lines, using only the published code:

```python
repeat(G, p - 1, p, D) == (1, 0)    # False
repeat(G, p + 1, p, D) == (1, 0)    # True
```

```text
    D is a quadratic NON-residue mod p
    G composed p-1 times == identity : False
    G composed p+1 times == identity : True
    -> the group has order p+1
```

That is the entire insight. Everything after it is standard.

### Step 2: Factor the order

```text
    41 distinct primes, largest 181
```

Trial division finishes instantly. This is the moment the challenge collapses:
a 255-bit group whose order is 181-smooth has no security at all.

### Step 3: Pohlig–Hellman

Solve the discrete log in each prime-power subgroup with baby-step
giant-step — the subgroups are tiny — and glue the residues with CRT.

```text
    a = 13785247101693744786632263428898779311432325840412419794948258105402538345957
    G^a reproduces the station's public point: True
```

Either harmonic works; the solver takes the station's.

### Step 4: Open the session

Compose the buoy's public point with the recovered harmonic, hash the shared
point, decrypt.

```bash
python3 unlock.py 13785247101693744786632263428898779311432325840412419794948258105402538345957
```

```text
Harmonic accepted: it is the station's.
sensei{the_conic_keeps_p_plus_one}
```

`unlock.py` verifies the candidate against the published public point before
doing anything else, so a player is never left wondering whether they are on
the right track.

## The decoys, and why each one is fair

| decoy | what it lures | why it is fair |
|---|---|---|
| The commissioning note | Accepting the engineers' framing, and with it the assumption that the relevant order is p−1. | Every word of it is true and the harness asserts so. It is a correct statement about the wrong group, which is exactly the failure the challenge is about. |
| `legacy/station-3.json` | It uses the same prime with a different `D` — an obvious "try the other parameter set". That `D` **is** a residue, so that conic really is `GF(p)*`, really does have order p−1 = 2q with q prime, and attacking it is a true 254-bit discrete log. | The record is headed `decommissioned` and says plainly that the harbour station does not use those parameters. TEST 5 asserts it is genuinely hard rather than assuming it. |
| `sensei{pellgate_lock_restored}` and `sensei{harmonic_drift_corrected}` | Submitting a string found in the download. | Both printed under `status UNCONFIRMED`, in a file that states the harness emitting them was withdrawn and never checked against a live station. |

Nothing else is decorative. There is no unused field in `station.json` and no
unused branch in `unlock.py`.

## Choosing the parameters

For anyone regenerating this, the search has four simultaneous requirements
and dropping any one of them breaks the challenge:

1. `p` prime, 255 bits;
2. `p+1` smooth — built as `2·3·5·7·…−1` so every factor is small enough for
   baby-step giant-step;
3. `(p−1)/2` prime, so the assumed attack is genuinely hopeless rather than
   merely inconvenient;
4. `D` a quadratic non-residue and `G` of full order `p+1`, so the answer is
   unique mod `p+1`.

Requirement 3 is the one that is easy to lose. If `p−1` happens to be smooth
too, the wrong approach also works and the challenge has no teeth. The search
found these in 46 attempts.

## Fairness review

| requirement | status |
|---|---|
| Flag not in the download | Ciphertext only, under the shared point |
| Harmonics not in the download | Only the public points |
| Nothing false in the attachment | Asserted: the note's claim is checked in TEST 2 |
| No guessing | `unlock.py` verifies a candidate against the public point |
| Decoys fail loudly | Station 3 is a real 254-bit DLP; asserted in TEST 5 |
| Unique answer | `G` has full order `p+1` |
| No external packages | Standard library only |
| Not claimed AI-proof | See below |

**On AI solvers.** This one splits sharply. A solver that recognises a Pell
conic as a norm-one torus has the order immediately and the rest is routine. A
solver that pattern-matches "discrete log modulo a prime" will reach for
`p−1`, find `(p−1)/2` prime, conclude the parameters are strong, and stall —
reinforced by a commissioning note that agrees with it. The challenge rewards
measuring over assuming, which is a habit rather than a fact, and habits are
exactly what a recall-driven solver lacks. That is a real edge and it is not a
guarantee. **Do not advertise it as AI-proof.**

## The complete solver

`solve.py` in full, so this document stands alone. Standard library only; it
finds the challenge files itself.

<!-- BEGIN EMBEDDED SOLVER: regenerate with solution/embed_solver.py -->
```python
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
```
<!-- END EMBEDDED SOLVER -->

Expected output:

<!-- BEGIN SOLVER OUTPUT -->
```text
station : slack-water/station.json
p is 255 bits, D = 2

[1] asking the group for its own order
    D is a quadratic NON-residue mod p
    G composed p-1 times == identity : False
    G composed p+1 times == identity : True
    -> the group has order p+1

[2] factoring that order
    41 distinct primes, largest 181

[3] Pohlig-Hellman on the station's harmonic
    a = 13785247101693744786632263428898779311432325840412419794948258105402538345957
    G^a reproduces the station's public point: True

[4] opening the session
    FLAG: sensei{the_conic_keeps_p_plus_one}
```
<!-- END SOLVER OUTPUT -->

## Final answer

```text
sensei{the_conic_keeps_p_plus_one}
```

Station harmonic: `13785247101693744786632263428898779311432325840412419794948258105402538345957`

## Lessons

**A group's order is a fact about the group, not about the modulus.** "Working
mod a 255-bit prime" says nothing on its own. The same prime here supports two
different groups with wildly different security, selected by a single
parameter that looks like a formatting detail. Which one you are in is
determined by a Legendre symbol, and nobody checked it.

**Hardening is only as good as the model it is hardening.** The engineers did
real work: they found a prime with `(p−1)/2` prime, for a reason they could
articulate, in response to an incident that actually happened. Every step of
that was competent. It protected a group they were not using. A security
property attached to the wrong object is not a weak defence: it is no defence,
and it is worse than none because it ends the conversation.

**Measure the object; do not infer it from its presentation.** The group will
answer a direct question in two lines. Nobody asked, because the presentation: a prime modulus, a generator, public points: matched a template everyone
already knew. The cost of checking was nothing. The cost of not checking was
the whole system.

**For real systems.** Torus-based and conic-based cryptosystems are real :
LUC, XTR and the Pell-conic schemes in the literature all live here, and they
are chosen precisely because `p+1` arithmetic can be cheaper. Every one of
them requires `p+1` to have a large prime factor, and that requirement is easy
to state, easy to omit from a parameter-generation script, and invisible in
every test that checks the scheme merely *works*. Validate the order of the
group you are actually in, and make the validation part of the key schedule
rather than part of the documentation.

>    darkbyte | CYBERSENSEI-EH

