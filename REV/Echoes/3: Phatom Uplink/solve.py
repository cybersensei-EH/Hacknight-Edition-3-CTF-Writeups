#!/usr/bin/env python3
"""Organizer solver for ECHOES: PHANTOM UPLINK (Level 3).

Recovers the uplink key and the Level 3 flag from the *distributed stripped
binary*. Self-contained: shares no module with the generator, so it cannot be
reading the answer out of organizer data.

    ./solve.py [--binary player/challenge] [--l2-flag 'sensei{...}'] [--disasm N]
"""
import argparse
import os
import subprocess
import sys
import time

MASK32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1

KEY_LENGTH = 32
STATE_WORDS = 8
NREG = 16
NBITS = KEY_LENGTH * 8
BLOB_MAGIC = b"ECHO3"
BLOB_VERSION = 0x03
FLAG_CT_LENGTH = 34

OP_LOADIN, OP_MOV, OP_XOR, OP_ROL, OP_XORC, OP_CHECK, OP_HALT, OP_ROR = range(0x10, 0x18)

MNEMONIC = {
    OP_LOADIN: "loadin", OP_MOV: "mov",   OP_XOR:  "xor",  OP_ROL:   "rol",
    OP_XORC:   "xorc",   OP_CHECK: "check", OP_HALT: "halt", OP_ROR:  "ror",
}


# ---------- primitives recovered from the binary ----------

def rotl32(x, r):
    r &= 31
    return x & MASK32 if r == 0 else ((x << r) | (x >> (32 - r))) & MASK32


def rotr32(x, r):
    r &= 31
    return x & MASK32 if r == 0 else ((x >> r) | (x << (32 - r))) & MASK32


def derive_key(passphrase):
    st = [(0x9E3779B9 * (i + 1)) & MASK32 for i in range(8)]
    for rnd in range(4):
        for i, p in enumerate(passphrase):
            j = (i + rnd * 5) & 7
            st[j] = (rotl32(st[j] ^ ((p + i) & 0xFF), 7) + 0x9E3779B9) & MASK32
            k = (j + 1) & 7
            st[k] = (st[k] ^ rotl32(st[j], 13)) & MASK32
    out = bytearray()
    for w in st:
        out += w.to_bytes(4, "little")
    return bytes(out)


def keystream(key, n):
    s0 = int.from_bytes(key[0:8], "little") ^ int.from_bytes(key[16:24], "little")
    s1 = int.from_bytes(key[8:16], "little") ^ int.from_bytes(key[24:32], "little")
    if s0 == 0 and s1 == 0:
        s0 = 0x9E3779B97F4A7C15
    out = bytearray()
    for _ in range(n):
        x, y = s0, s1
        s0 = y
        x ^= (x << 23) & MASK64
        s1 = x ^ y ^ (x >> 17) ^ (y >> 26)
        out.append((((s1 + y) & MASK64) >> 24) & 0xFF)
    return bytes(out)


# ---------- stage 0: lift the microcode out of the binary ----------

def find_blob(data, l2_flag):
    """The keystream does not depend on where the ciphertext sits, so the first
    six plaintext bytes give a fixed byte pattern to search the file for."""
    head = BLOB_MAGIC + bytes([BLOB_VERSION])
    ks_head = keystream(derive_key(l2_flag), len(head))
    pattern = bytes(a ^ b for a, b in zip(ks_head, head))

    off = data.find(pattern)
    while off != -1:
        # length fields live just past the header, so decrypt a short prefix first
        ks10 = keystream(derive_key(l2_flag), 10)
        pre = bytes(a ^ b for a, b in zip(data[off:off + 10], ks10))
        n_instr = int.from_bytes(pre[6:8], "little")
        pool_len = int.from_bytes(pre[8:10], "little")
        total = 10 + 4 * n_instr + 4 * pool_len + 2

        if 0 < n_instr <= 512 and 0 < pool_len <= 128 and off + total <= len(data):
            ks = keystream(derive_key(l2_flag), total)
            blob = bytes(a ^ b for a, b in zip(data[off:off + total], ks))
            if (sum(blob[:-2]) & 0xFFFF) == int.from_bytes(blob[-2:], "little"):
                program = blob[10:10 + 4 * n_instr]
                base = 10 + 4 * n_instr
                pool = [int.from_bytes(blob[base + 4 * i:base + 4 * i + 4], "little")
                        for i in range(pool_len)]
                return off, program, pool
        off = data.find(pattern, off + 1)

    return None, None, None


def disassemble(program, limit=None):
    out = []
    n = len(program) // 4
    for pc in range(n if limit is None else min(n, limit)):
        op, a, b, c = program[4 * pc:4 * pc + 4]
        m = MNEMONIC.get(op, "??? 0x%02X" % op)
        if op == OP_LOADIN:
            txt = "%-7s r%-2d, in[%d]" % (m, a, c)
        elif op in (OP_MOV, OP_XOR):
            txt = "%-7s r%-2d, r%d" % (m, a, b)
        elif op in (OP_ROL, OP_ROR):
            txt = "%-7s r%-2d, %d" % (m, a, c)
        elif op in (OP_XORC, OP_CHECK):
            txt = "%-7s r%-2d, pool[%d]" % (m, a, c)
        else:
            txt = m
        out.append("  %4d: %s" % (pc, txt))
    return out


# ---------- stage 1: emulate, lift the linear system, invert it ----------

def vm_digest(program, pool, candidate):
    """Run the microcode and return the eight state words (ignoring CHECKs)."""
    r = [0] * NREG
    words = [int.from_bytes(candidate[4 * i:4 * i + 4], "little")
             for i in range(STATE_WORDS)]
    n = len(program) // 4
    for pc in range(n):
        op, a, b, c = program[4 * pc:4 * pc + 4]
        if op == OP_LOADIN:
            r[a] = words[c % STATE_WORDS]
        elif op == OP_MOV:
            r[a] = r[b]
        elif op == OP_XOR:
            r[a] ^= r[b]
        elif op == OP_ROL:
            r[a] = rotl32(r[a], c)
        elif op == OP_XORC:
            r[a] ^= pool[c % len(pool)]
        elif op == OP_ROR:
            r[a] = rotr32(r[a], c)
        elif op == OP_CHECK:
            pass
        elif op == OP_HALT:
            break
        r[a] &= MASK32
    return r[:STATE_WORDS]


def check_targets(program, pool):
    """The CHECK instructions name the expected digest words, in order."""
    targets = []
    n = len(program) // 4
    for pc in range(n):
        op, a, b, c = program[4 * pc:4 * pc + 4]
        if op == OP_CHECK:
            targets.append((a, pool[c % len(pool)]))
    targets.sort(key=lambda t: t[0])
    return [v for _, v in targets]


def words_to_int(words):
    v = 0
    for i, w in enumerate(words):
        v |= (w & MASK32) << (32 * i)
    return v


def build_system(program, pool):
    """digest(x) = A.x XOR b over GF(2); recover A and b by probing."""
    b = words_to_int(vm_digest(program, pool, bytes(KEY_LENGTH)))
    rows = [0] * NBITS
    for j in range(NBITS):
        x = bytearray(KEY_LENGTH)
        x[j // 8] |= 1 << (j % 8)
        col = words_to_int(vm_digest(program, pool, bytes(x))) ^ b
        for i in range(NBITS):
            if (col >> i) & 1:
                rows[i] |= 1 << j
    return rows, b


def solve_gf2(rows, rhs):
    """Gauss-Jordan over GF(2). Returns (solution_int, rank)."""
    work = [(rows[i], (rhs >> i) & 1) for i in range(NBITS)]
    pivot_of = {}
    rank = 0
    for col in range(NBITS):
        piv = None
        for idx in range(rank, len(work)):
            if (work[idx][0] >> col) & 1:
                piv = idx
                break
        if piv is None:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        pm, pb = work[rank]
        for idx in range(len(work)):
            if idx != rank and ((work[idx][0] >> col) & 1):
                m, bb = work[idx]
                work[idx] = (m ^ pm, bb ^ pb)
        pivot_of[col] = rank
        rank += 1
    if rank != NBITS:
        return None, rank
    x = 0
    for col, idx in pivot_of.items():
        if work[idx][1]:
            x |= 1 << col
    return x, rank


# ---------- stage 2: open the handshake payload ----------

def find_flag(data, uplink_key):
    ks = keystream(derive_key(uplink_key), FLAG_CT_LENGTH)
    pattern = bytes(a ^ b for a, b in zip(ks, b"sensei{"))

    off = data.find(pattern)
    while off != -1:
        if off + FLAG_CT_LENGTH <= len(data):
            plain = bytes(a ^ b for a, b in zip(data[off:off + FLAG_CT_LENGTH], ks))
            flag, csum = plain[:-1], plain[-1]
            if (sum(flag) & 0xFF) == csum and flag.endswith(b"}"):
                return off, flag
        off = data.find(pattern, off + 1)

    return None, None


def main():
    here = os.path.dirname(os.path.abspath(__file__))

    ap = argparse.ArgumentParser()
    ap.add_argument("--binary",
                    default=os.path.join(here, "..", "..", "player", "challenge"))
    ap.add_argument("--l2-flag", default="sensei{phantom_carrier_decoded}")
    ap.add_argument("--disasm", type=int, metavar="N",
                    help="also print the first N lifted instructions")
    ap.add_argument("--no-run", action="store_true")
    args = ap.parse_args()

    path = os.path.abspath(args.binary)
    data = open(path, "rb").read()
    l2 = args.l2_flag.encode()

    print("target : %s (%d bytes)" % (path, len(data)))
    print("level 2: %s" % args.l2_flag)
    print()

    t0 = time.time()

    print("[1] lifting the sealed microcode image")
    off, program, pool = find_blob(data, l2)
    if program is None:
        print("    FAILED: no window decrypts to a valid microcode image")
        return 1
    print("    found at file offset 0x%04X" % off)
    print("    program : %d instructions" % (len(program) // 4))
    print("    pool    : %d words" % len(pool))
    ops = sorted({program[i] for i in range(0, len(program), 4)})
    print("    opcodes : %s" % ", ".join("0x%02X" % o for o in ops))
    if args.disasm:
        print("\n".join(disassemble(program, args.disasm)))
    print()

    print("[2] inverting the microcode over GF(2)")
    rows, b = build_system(program, pool)
    targets = check_targets(program, pool)
    if len(targets) != STATE_WORDS:
        print("    FAILED: expected %d CHECKs, found %d" % (STATE_WORDS, len(targets)))
        return 1
    weights = [bin(r).count("1") for r in rows]
    print("    equations    : %d, mean weight %.1f bits" % (len(rows), sum(weights) / len(weights)))
    x, rank = solve_gf2(rows, words_to_int(targets) ^ b)
    print("    matrix rank  : %d / %d" % (rank, NBITS))
    if x is None:
        print("    FAILED: system is not uniquely solvable")
        return 1
    uplink = bytes((x >> (8 * i)) & 0xFF for i in range(KEY_LENGTH))
    print("    uplink key   : %s" % uplink.decode("latin-1"))
    print()

    print("[3] opening the handshake payload")
    foff, flag = find_flag(data, uplink)
    if flag is None:
        print("    FAILED: no window decrypts to a checksum-valid flag")
        return 1
    print("    found at file offset 0x%04X" % foff)
    print("    LEVEL 3 FLAG: %s" % flag.decode())
    print()
    print("solved in %.2fs" % (time.time() - t0))

    if args.no_run:
        return 0

    print()
    print("[4] confirming against the binary")
    proc = subprocess.run(
        [path],
        input=(args.l2_flag + "\n" + uplink.decode("latin-1") + "\n").encode(),
        capture_output=True, timeout=60,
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
