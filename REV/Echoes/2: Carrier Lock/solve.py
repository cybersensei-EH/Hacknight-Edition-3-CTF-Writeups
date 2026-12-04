#!/usr/bin/env python3
"""Organizer solver for ECHOES: CARRIER LOCK (Level 2).

Recovers the carrier key and the Level 2 flag from the *distributed stripped
binary*, using only what static analysis of that binary yields. Deliberately
self-contained: it shares no module with the generator, so it cannot be reading
the answer out of organizer data.

    ./solve.py [--binary player/challenge] [--l1-flag 'sensei{...}']
"""
import argparse
import os
import subprocess
import sys
import time

MASK32 = 0xFFFFFFFF

KEY_LENGTH = 24
BLOB_LENGTH = 40
FLAG_CT_LENGTH = 32
BLOB_MAGIC = b"ECHO2"
BLOB_VERSION = 0x02
CHARSET = range(32, 127)


# ---------- primitives recovered from the binary ----------

def rol8(x, r):
    return ((x << r) | (x >> (8 - r))) & 0xFF


def rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & MASK32


def derive_key(passphrase):
    st = bytearray((0x5C + i * 0x1B) & 0xFF for i in range(16))
    for rnd in range(4):
        for i, p in enumerate(passphrase):
            j = (i + rnd * 7) & 15
            st[j] = rol8(st[j] ^ p, (i % 7) + 1)
            k = (j + 1) & 15
            st[k] = (st[k] + st[j] + rnd * 0x3D) & 0xFF
    return bytes(st)


def keystream(key, n):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def mix_step(s, ch, i):
    s ^= ch ^ ((0x1F + i * 13) & 0xFF)
    s = rotl32(s, 11)
    s = (s * 0x5BD1E995) & MASK32
    s ^= s >> 15
    return (s + 0x9E3779B9) & MASK32


def checkpoint_of(s):
    return (s >> 19) & 0x3F


# ---------- stage 0: locate and open the sealed tuning table ----------

def find_tuning_table(blob_bytes, l1_flag):
    """Slide a fixed keystream over the whole file looking for the blob.

    The keystream depends only on the key, not on where the ciphertext sits,
    so one keystream is XORed against every candidate window.
    """
    ks = keystream(derive_key(l1_flag), BLOB_LENGTH)

    for off in range(len(blob_bytes) - BLOB_LENGTH + 1):
        window = blob_bytes[off:off + BLOB_LENGTH]
        plain = bytes(a ^ b for a, b in zip(window, ks))

        if plain[:5] != BLOB_MAGIC or plain[5] != BLOB_VERSION:
            continue

        stored = int.from_bytes(plain[-2:], "little")
        if (sum(plain[:-2]) & 0xFFFF) != stored:
            continue

        return off, {
            "init_state": int.from_bytes(plain[6:10], "little"),
            "final_state": int.from_bytes(plain[10:14], "little"),
            "checkpoints": list(plain[14:14 + KEY_LENGTH]),
        }

    return None, None


# ---------- stage 1: search the carrier key ----------

def recover_carrier_key(rx, verbose=True):
    """Breadth-first over the 6-bit checkpoints, then filter on the final state.

    Each checkpoint leaks only 6 bits of a 32-bit state, so roughly 95/64 of
    the printable charset survives per position. The tree is pruned hard enough
    to stay small but never collapses to one path until the final state is
    applied.
    """
    level = [(rx["init_state"], b"")]
    widths = []

    for i, want in enumerate(rx["checkpoints"]):
        nxt = []
        for s, prefix in level:
            for ch in CHARSET:
                s2 = mix_step(s, ch, i)
                if checkpoint_of(s2) == want:
                    nxt.append((s2, prefix + bytes([ch])))
        level = nxt
        widths.append(len(level))

        if not level:
            return None, widths

    survivors = [p for s, p in level if s == rx["final_state"]]

    if verbose:
        print("    survivors by depth: %s" % widths)
        print("    passed all %d checkpoints : %d paths" % (KEY_LENGTH, widths[-1]))
        print("    matched 32-bit final state: %d path(s)" % len(survivors))

    if len(survivors) != 1:
        return None, widths

    return survivors[0], widths


# ---------- stage 2: open the flag payload ----------

def find_flag(blob_bytes, carrier_key):
    ks = keystream(derive_key(carrier_key), FLAG_CT_LENGTH)

    for off in range(len(blob_bytes) - FLAG_CT_LENGTH + 1):
        window = blob_bytes[off:off + FLAG_CT_LENGTH]
        plain = bytes(a ^ b for a, b in zip(window, ks))

        flag, csum = plain[:-1], plain[-1]
        if (sum(flag) & 0xFF) != csum:
            continue
        if not flag.startswith(b"sensei{") or not flag.endswith(b"}"):
            continue

        return off, flag

    return None, None


def main():
    here = os.path.dirname(os.path.abspath(__file__))

    ap = argparse.ArgumentParser()
    ap.add_argument("--binary",
                    default=os.path.join(here, "..", "..", "player", "challenge"))
    ap.add_argument("--l1-flag", default="sensei{dead_frequency_protocol}")
    ap.add_argument("--no-run", action="store_true",
                    help="skip the end-to-end check against the binary")
    args = ap.parse_args()

    path = os.path.abspath(args.binary)
    data = open(path, "rb").read()
    l1 = args.l1_flag.encode()

    print("target : %s (%d bytes)" % (path, len(data)))
    print("level 1: %s" % args.l1_flag)
    print()

    t0 = time.time()

    print("[1] locating the sealed tuning table")
    off, rx = find_tuning_table(data, l1)
    if rx is None:
        print("    FAILED: no window decrypts to a valid blob")
        return 1
    print("    found at file offset 0x%04X" % off)
    print("    init state  : 0x%08X" % rx["init_state"])
    print("    final state : 0x%08X" % rx["final_state"])
    print("    checkpoints : %s" % rx["checkpoints"])
    print()

    print("[2] searching the carrier key")
    carrier, widths = recover_carrier_key(rx)
    if carrier is None:
        print("    FAILED: search did not converge to one key")
        return 1
    print("    carrier key : %s" % carrier.decode())
    print()

    print("[3] opening the lock payload")
    foff, flag = find_flag(data, carrier)
    if flag is None:
        print("    FAILED: no window decrypts to a checksum-valid flag")
        return 1
    print("    found at file offset 0x%04X" % foff)
    print("    LEVEL 2 FLAG: %s" % flag.decode())
    print()
    print("solved in %.2fs" % (time.time() - t0))

    if args.no_run:
        return 0

    print()
    print("[4] confirming against the binary")
    proc = subprocess.run(
        [path],
        input=(args.l1_flag + "\n" + carrier.decode() + "\n").encode(),
        capture_output=True,
        timeout=30,
    )
    out = proc.stdout.decode(errors="replace")
    if flag.decode() in out:
        print("    binary printed the recovered flag -- CONFIRMED")
        return 0

    print("    MISMATCH: binary did not print it")
    print(out)
    return 1


if __name__ == "__main__":
    sys.exit(main())
