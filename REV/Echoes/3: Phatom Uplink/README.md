# ECHOES: PHANTOM UPLINK

| Field | Details |
|---|---|
| Category | `Reverse Engineering` |
| Series | `ECHOES, part 3 of 3 (final)` |
| Difficulty | `Insane` |
| Points | `600 pts` |
| Author | `darkbyte@cybersensei-EH` |
| Prerequisite | `Echoes: Carrier Lock (its flag is required at runtime)` |
| Flag | `sensei{uplink_handshake_complete}` |
| Uplink key (puzzle answer, not the flag) | `realign_dish_and_squelch_the_air` |

---

## Synopsis

The player receives a stripped Linux x86-64 ELF executable named `challenge`. It asks for two inputs in sequence:

1. A **Level 2 authorisation**: the flag from *Echoes: Carrier Lock*.
2. A **32-byte uplink key**.

The first input is never compared against anything. It is key material that decrypts a 1,136-byte **microcode image**, a program for a small virtual machine built into the binary. Until that decryption succeeds the VM has no program to run, so there is no verifier at all.

The second input is the real task. The microcode consumes the 32-byte key, reduces it to a single 32-bit accumulator, and the binary accepts if and only if that accumulator is zero. No partial feedback is given.

Two different answers are in play: players **reverse** the uplink key, and **submit** the flag the binary prints.

Misleading material is reached through `--diag` at the first prompt:

- An archived candidate: `sensei{uplink_restored_manually}`
- An archived candidate: `sensei{handshake_bypass_2024}`
- A retained opcode, `0x17`, that the live microcode never emits

Both candidates print under `Status: UNCONFIRMED -- handshake never returned zero`.

---

## Skills Required

- Basic Linux ELF analysis (`file`, `strings`, `readelf`, `objdump`)
- Static analysis with a decompiler (Ghidra)
- Recognising xorshift128+ and ARX-style key derivation
- Reversing a bytecode interpreter (dispatch `switch` to instruction set)
- Linear algebra over GF(2) (or an SMT solver)
- Python scripting

---

## Skills Learned

- Recognising a custom VM and recovering its instruction set from a dispatch loop
- Decrypting and lifting an embedded program, then disassembling it
- Telling reachable code from retained-but-dead handlers
- Spotting that a program is affine over GF(2) and inverting it with Gauss-Jordan elimination

---

## Where This Sits in the Series

The three challenges escalate in *kind*, not merely in degree: each level's weakness defined the next one's job.

| | Mechanism | Player's work | Weakness it fixed |
|---|---|---|---|
| **L1** Dead Frequency | Per-character constraint, one printable solution each | Reverse the formula | None (it *was* the weakness: the flag fell out byte by byte) |
| **L2** Carrier Lock | 6 of 32 state bits compared per byte, plus a final digest | Pruned search: 46,775 survivors to 1 | L1's per-byte independence |
| **L3** Phantom Uplink | Custom VM; the whole 256-bit key reduced to one accumulator | Lift the program, then invert it algebraically | L2 still had per-byte structure to prune on |

Level 2 was solvable because its checks were positional: a prefix could be judged before the rest of the key existed. Level 3 removes that. Every output bit depends on nearly the whole key, so there is no prefix to prune and nothing to search; the player must understand the transform and invert it.

Level 1's write-up noted it "is not a custom virtual machine." This one is, deliberately: it is the last challenge in the series, so it is the right place for the heavier structural work.

---

## Capturing the flag

Quick manual checks:

| Test | Command | Expected |
|---|---|---|
| Diagnostic branch | `printf '%s\n' '--diag' \| ./player/challenge` | Decoys, marked unconfirmed |
| Wrong authorisation | `printf '%s\n' 'sensei{not_the_flag}' \| ./player/challenge` | Rejected |
| Right auth, wrong key | `printf '%s\n%s\n' 'sensei{phantom_carrier_decoded}' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \| ./player/challenge` | Rejected |
| Full solve | `printf '%s\n%s\n' 'sensei{phantom_carrier_decoded}' 'realign_dish_and_squelch_the_air' \| ./player/challenge` | Accepted |

Successful response:

```text
Handshake accepted. Uplink established.
Level 3 flag: sensei{uplink_handshake_complete}
```

---

### Enumeration

#### Initial Reconnaissance

```bash
file challenge
strings -a challenge | grep -E 'DIAG|ARCHIVE|sensei|Microcode|Handshake'
readelf -h challenge
readelf -S challenge
readelf -s challenge
objdump -d -M intel challenge | less
```

**Key observations:**

- The target is a stripped Linux x86-64 ELF.
- Strings give the banner, the prompts and the two archived candidates, both labelled unconfirmed.
- Note what is *absent*: no magic value, no format hint, no flag. Unlike Level 2, which left `ECHO2` visible on purpose, there is no header string to anchor on, because the only structured data in the file is encrypted and its header is validated by hash.
- Two `.rodata` arrays stand out: one large (1,136 bytes) and one small (34 bytes).
- There are two inputs and two validation sites. The first derives a key, generates a stream, XORs the large array and checks a header. The second is a loop with a `switch` on a byte, i.e. a dispatch table. Recognising that loop as an interpreter is the pivotal moment of the challenge.

#### Ghidra

1. Import `challenge` and run default auto-analysis.
2. Follow `main` to both prompts (search strings for `Microcode image loaded` and `Handshake accepted`, then follow cross-references).
3. In the first path, identify the 64-bit PRNG (shifts of 23, 17, 26 and an addition: xorshift128+) and the ARX sponge feeding it.
4. In the second path, find the dispatch `switch`. Recover each case: operand positions, which use `r[a]`/`r[b]`, which use `c`, which touch the pool, and which writes the accumulator.

Eight cases is a small instruction set. Write them down as a table; that table is the deliverable of this step. If Ghidra renders the switch as a jump table, the table's targets are the eight handlers.

---

### Vulnerability Analysis

#### Finding the Pivot Points

- **Pivot 1: The first prompt is key material, not a password.** Nothing is compared against it.
- **Pivot 2: The dispatch loop is an interpreter.** The real verifier is a program hidden in an encrypted blob.
- **Pivot 3: The program is affine over GF(2).** No carries, no multiplication, no lookups, so the whole thing is a linear system.
- **Pivot 4: `check` ORs into one accumulator.** There is no partial-credit signal, so hill-climbing is useless and inversion is the only route.

---

### Stage 0: Unlock (the Level 2 flag as a key)

Same gating pattern as Level 2, deliberately different primitives, so a Level 2 solver gets familiarity but not a copy-paste.

1. **Key derivation.** A 32-bit ARX sponge folds the passphrase into a 32-byte key. State starts at `st[i] = 0x9E3779B9 * (i+1)`. Each pass performs `st[j] = rotl32(st[j] ^ (p+i), 7) + 0x9E3779B9` then `st[j+1] ^= rotl32(st[j], 13)`, with `j = (i + 5*round) & 7`. (Level 2 used an 8-bit sponge.)
2. **Keystream.** That key seeds **xorshift128+**, and the output byte is bits 24-31 of each `s1 + y`. (Level 2 used RC4.)
3. **Decrypt.** 1,136 bytes of `uplink_blob[]` are XORed with the keystream.
4. **Validate.** The plaintext must begin `ECHO3`, carry version `0x03`, have self-consistent length fields, and match its trailing 16-bit sum.

The magic is *not* compared as a string literal. The binary takes an FNV-1a hash of the six header bytes and compares it against a baked constant, so `ECHO3` never appears in the shipped file. The player still gets a verification oracle the moment they decrypt correctly, because the plaintext header reads `ECHO3`.

Decrypted image layout:

| Offset | Size | Contents |
|---|---|---|
| 0 | 5 | magic `ECHO3` |
| 5 | 1 | version `0x03` |
| 6 | 2 | instruction count = 241 (LE) |
| 8 | 2 | constant-pool length = 40 (LE) |
| 10 | 964 | the program, 4 bytes per instruction |
| 974 | 160 | the constant pool, 40 LE `uint32` |
| 1134 | 2 | sum16 of bytes 0-1133 (LE) |

In Level 2 the sealed blob held *data*. Here it holds the **program itself**: without the Level 2 flag the binary contains an interpreter and no code for it to run.

---

### Stage 1: The virtual machine and the key

#### The VM

Fixed-width 4-byte instructions `[op, a, b, c]`, 16 registers, one 32-bit accumulator. Registers `r0`-`r7` hold the state; the generator uses `r8` as scratch.

| Op | Mnemonic | Effect |
|---|---|---|
| `0x10` | `loadin a, c` | `r[a] = uplink_word[c]` (LE `uint32` from key bytes `4c..4c+3`) |
| `0x11` | `mov a, b` | `r[a] = r[b]` |
| `0x12` | `xor a, b` | `r[a] ^= r[b]` |
| `0x13` | `rol a, c` | `r[a] = rotl32(r[a], c)` |
| `0x14` | `xorc a, c` | `r[a] ^= pool[c]` |
| `0x15` | `check a, c` | `acc \|= r[a] ^ pool[c]` |
| `0x16` | `halt` | stop; accept iff `acc == 0` |
| `0x17` | `ror a, c` | legacy; in the dispatch table, never emitted |

The interpreter masks register indices to 4 bits and takes pool indices modulo the pool length, so a corrupted image cannot read out of bounds. Lengths are bounds-checked before the `memcpy`.

Two properties are the whole challenge:

- Every live operation is **linear over GF(2)** in the input bits. XOR is addition, rotation is a bit permutation, pool XORs are constants.
- `check` **ORs** into a single accumulator, so partial agreement looks exactly like total disagreement.

#### What the program computes

241 instructions: 8 `loadin`, then 4 rounds over the 8 state words (each word mixed with two rotated siblings and a round constant), then 8 `check` and `halt`.

```text
loadin r0..r7, in[0..7]
repeat 4 rounds:
    for i in 0..7:
        r[i] ^= rotl32(r[(i+1) & 7], k1)      # via mov/rol/xor
        r[i] ^= rotl32(r[(i+3) & 7], k2)
        r[i] ^= pool[round_constant]
check r0..r7 against pool[32..39]
halt
```

Rotation amounts come from `1 + ((8*round + i)*7 + tap*11) % 31`, so they vary per position and are visible in the lifted program.

Because the whole thing is affine:

```text
digest(x) = A·x ⊕ b        over GF(2),  A is 256×256, x is the 256-bit key
```

Acceptance means `A·x = target ⊕ b`. Measured properties:

```text
instructions              : 241
constant pool             : 40 words (32 round constants + 8 targets)
matrix rank               : 256 / 256   -> exactly one accepted key
mean equation weight      : 105.5 bits of 256
input bytes per output bit: min 30, max 32, mean 31.7  (of 32)
equations touching <= 1 input byte: 0
```

Full rank makes the answer unique. The diffusion figures kill every byte-at-a-time approach: no equation involves fewer than 30 of the 32 key bytes.

#### Solving approach

1. **Lift.** Reimplement the KDF and xorshift128+, derive a key from the Level 2 flag, XOR the 1,136-byte array, and confirm `ECHO3`, the version, the length fields and the trailing sum. Parse out 241 instructions and 40 pool words and disassemble them with the table above. A correct lift produces an obviously regular program: eight loads, a repeating mix pattern, eight checks, a halt.
2. **Separate decoys.** Opcode `0x17` appears in the dispatch table but never in the lifted program. Checking which opcodes the image contains takes one line.
3. **Invert.** Recover the system by probing your own emulator: `b = digest(0)`, and column `j` of `A` is `digest(e_j) ⊕ b` for each of the 256 unit vectors. Read the eight expected words from the `check` instructions, then solve `A·x = target ⊕ b` by Gauss-Jordan elimination over GF(2). Full rank means a unique solution.

No understanding of what the program *means* is needed, only a faithful emulator: 257 emulator runs and one elimination recover the key. An SMT solver on the bit-level constraints is an equally valid route.

**Uplink key:** `realign_dish_and_squelch_the_air`

---

### Stage 2: The flag

The validated uplink key goes through the same KDF and keystream, decrypting `handshake_payload[]`: 34 bytes, being 33 flag bytes plus a one-byte sum check. The flag exists only as ciphertext, and the checksum confirms correct decryption, so no `sensei{` prefix is needed in the verifying code.

Players can derive the key and run the keystream themselves, or simply feed the recovered uplink key to the binary and let it print the flag. Both are intended.

```bash
python3 solve.py
```

Runtime is about 0.05 seconds.

**Flag:** `sensei{uplink_handshake_complete}`

Reached by supplying `sensei{phantom_carrier_decoded}` at the first prompt and `realign_dish_and_squelch_the_air` at the second.

---

## The Complete Solver

`solution/solve.py` is the reference solver, reproduced in full so this write-up stands on its own. Run it from `organizer/solution/`:

```bash
python3 solve.py                 # recover the key and the flag, then confirm against the binary
python3 solve.py --disasm 20     # also print the first 20 lifted instructions
python3 solve.py --help          # options
```

It needs only the Python 3 standard library (no z3, no numpy). It reads the ciphertexts out of the distributed stripped binary rather than hardcoding them, so it also checks that a rebuilt binary is still solvable.

```python
#!/usr/bin/env python3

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
```

Expected output:

```text
target : player/challenge (14304 bytes)
level 2: sensei{phantom_carrier_decoded}

[1] lifting the sealed microcode image
    found at file offset 0x23C0
    program : 241 instructions
    pool    : 40 words
    opcodes : 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16

[2] inverting the microcode over GF(2)
    equations    : 256, mean weight 105.5 bits
    matrix rank  : 256 / 256
    uplink key   : realign_dish_and_squelch_the_air

[3] opening the handshake payload
    found at file offset 0x22B0
    LEVEL 3 FLAG: sensei{uplink_handshake_complete}

solved in 0.06s

[4] confirming against the binary
    binary printed the recovered flag -- CONFIRMED
```

---

## The Decoys, and Why Each Is Fair

| Decoy | Purpose | Why it is fair |
|---|---|---|
| `sensei{uplink_restored_manually}`, `sensei{handshake_bypass_2024}` | Catch submit-the-first-string players; visible to `strings` | Printed under `Status: UNCONFIRMED -- handshake never returned zero` |
| Opcode `0x17` (`ror`) in the dispatch table, never emitted | Punishes assuming every handler is reachable; tests whether the player checked the image's opcode set | `--diag` says it is retained for rev C images and superseded; checking opcodes in the lifted program is a one-liner and `solve.py` prints the set; implementing it breaks nothing |

Nothing else is decorative: one unreachable handler, every pool word referenced, every instruction affecting the result. Two items were removed during authoring:

- An early draft had an unused `loadc` opcode. It was accidental, not a labelled decoy, so it was deleted and the opcodes renumbered. One labelled legacy handler is a clue; two unexplained ones are sloppiness.
- The `--diag` handler originally reported a slice of the real initial state, leaking sealed data into the unsealed path. It now reports a synthetic sample.

---


## References

- `file`, `strings`, `readelf`, `objdump` (GNU binutils)
- Ghidra: https://ghidra-sre.org/
- Previous challenges in the series: *Echoes: Dead Frequency*, *Echoes: Carrier Lock*

---

> "A handler existing does not mean it runs."

> darkbyte@cybersensei-EH
