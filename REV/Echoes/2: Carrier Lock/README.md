# ECHOES: CARRIER LOCK

| Field | Details |
|---|---|
| Category | Reverse Engineering |
| Series | ECHOES, part 2 of 3 |
| Difficulty | Hard (validate with playtesting) |
| Points | 450 pts |
| Author | darkbyte@cybersensei-EH |
| Prerequisite | Echoes: Dead Frequency (its flag is required at runtime) |
| Flag | `sensei{phantom_carrier_decoded}` |
| Carrier key (puzzle answer, not the flag) | `lock_sideband_at_1420mhz` |

---

## Synopsis

The player receives a stripped Linux x86-64 ELF executable named `challenge`. It asks for two inputs in sequence:

1. A **Level 1 authorisation**: the flag from *Echoes: Dead Frequency*.
2. A **24-byte carrier key**.

The first input is never compared against anything. It is key material used to decrypt a sealed table of reference values; until that succeeds, the verifier has nothing to check a carrier key against. The second input is the real reverse-engineering task. Once it is correct, the binary derives a second key from it and decrypts the flag.

Two different answers are in play: players **reverse** the carrier key, and **submit** the flag the binary prints.

The binary also contains misleading material reached through a `--diag` switch at the first prompt:

- An archived candidate: `sensei{carrier_lock_restored}`
- An archived candidate: `sensei{sideband_echo_2024}`
- A deprecated checkpoint extractor that reads the wrong bits of state

These are decoys, not flags. Both candidates print under `Status: UNCONFIRMED -- rejected by carrier verification`.

---

## Skills Required

- Basic Linux ELF analysis (`file`, `strings`, `readelf`, `objdump`)
- Static analysis with a decompiler (Ghidra)
- Recognising RC4 (S-box initialisation and swap loop)
- 32-bit wrapping arithmetic, rotations and multiplicative mixing
- Python scripting for a pruned depth-first search

---

## Skills Learned

- Identifying a keystream cipher and key-derivation routine in a stripped binary
- Using a known magic value (`ECHO2`) as a verification oracle
- Why a lossy per-byte check forces a search instead of a direct inversion
- Pruning a huge search space with partial checks, then selecting with a full-width digest

---

## Why This Build Exists

Level 1's write-up ended with a caveat: its second constraint depended only on the character and the index, so each position collapsed to exactly one printable candidate and the rolling-state chain was never needed.

This challenge is the revision. Carrier Lock makes the per-byte comparison **deliberately lossy**: each step exposes only 6 bits of a 32-bit state, so no single position identifies its character. Disambiguation is pushed into the chain and a final full-width digest. The property is measured, not assumed (see Stage 1).

---

## Capturing the flag

### Author-side build and validation

```bash
organizer/build.sh
organizer/build.sh verify              # byte-for-byte reproducibility check
organizer/solution/run_tests.sh
organizer/solution/solve.py
```

Expected binary identification: ELF 64-bit LSB PIE, x86-64, dynamically linked, stripped, no build-id.

Expected test result: 22 assertions passed, 0 failed, across seven required scenarios, plus an end-to-end solve confirmed against the binary. Captured output is in `test_results.txt` and the scenario transcripts.

Quick manual checks:

| Test | Command | Expected |
|---|---|---|
| Diagnostic branch | `printf '%s\n' '--diag' \| ./player/challenge` | Decoys, marked unconfirmed |
| Wrong authorisation | `printf '%s\n' 'sensei{not_the_flag}' \| ./player/challenge` | Rejected |
| Right auth, wrong carrier | `printf '%s\n%s\n' 'sensei{dead_frequency_protocol}' 'aaaaaaaaaaaaaaaaaaaaaaaa' \| ./player/challenge` | Rejected |
| Full solve | `printf '%s\n%s\n' 'sensei{dead_frequency_protocol}' 'lock_sideband_at_1420mhz' \| ./player/challenge` | Accepted |

Successful response:

```text
Carrier lock achieved. Sideband decoded.
Level 2 flag: sensei{phantom_carrier_decoded}
```

---

### Enumeration

#### Initial Reconnaissance

```bash
file challenge
strings -a challenge | grep -E 'ECHO|CARRIER|DIAG|ARCHIVE|sensei|Tuning|Carrier'
readelf -h challenge
readelf -S challenge
readelf -s challenge
objdump -d -M intel challenge > disassembly.txt
```

**Key observations:**

- The target is a stripped Linux x86-64 ELF.
- Strings reveal the prompts, the two archived candidates and the magic value `ECHO2`. The real flag is not present in the file in any form.
- `ECHO2` is deliberate: it gives the player a verification oracle for Stage 0, so the authorisation step can be confirmed before attacking Stage 1.
- Two small `.rodata` arrays of 40 and 32 bytes stand out.
- There are two distinct validation sites, not one.

#### Ghidra

1. Create a new non-shared project and import `challenge`.
2. Run auto-analysis with the default analyzers.
3. Follow the entry point into `main` and find both prompts (search strings for `Tuning table decrypted` and `Carrier lock achieved`, then follow cross-references).
4. Identify the 256-byte S-box initialisation and swap loop: this is RC4.
5. Identify the 16-byte sponge feeding it as the key derivation.
6. Find the loop comparing a six-bit slice of a 32-bit value per input byte.

---

### Vulnerability Analysis

#### Finding the Pivot Points

- **Pivot 1: The first prompt is not a password check.** Nothing is compared against it; it is key material.
- **Pivot 2: RC4.** Recognising it early collapses most of Stage 0.
- **Pivot 3: The lossy comparison.** Count the bits the check looks at (6 of 32), then count how many characters pass. One position cannot reveal its character, but the chain and the final check can.

#### Separating decoys from the real verifier

`--diag` at the first prompt reaches the archived candidates and a deprecated checkpoint extractor. Neither performs carrier verification. The deprecated extractor reads `(s >> 3) & 0x3F`; the live one reads `(s >> 19) & 0x3F`. The `--diag` output states the deprecated slice is superseded.

---

### Stage 0: Unlock (the Level 1 flag as a key)

The Level 1 flag is never stored in the binary and never compared to anything.

1. **Key derivation.** A 4-round byte sponge folds the passphrase into a 16-byte key. State starts at `st[i] = 0x5C + 0x1B*i`. Each pass performs `st[j] = rol8(st[j] ^ p, (i mod 7) + 1)` then `st[j+1] += st[j] + 0x3D*round`, with `j = (i + 7*round) & 15`.
2. **Keystream.** That key seeds RC4 (standard KSA/PRGA).
3. **Decrypt.** 40 bytes of `tuning_table[]` are XORed with the keystream.
4. **Validate.** The plaintext must begin `ECHO2`, carry version `0x02`, and match its own trailing 16-bit sum. A wrong authorisation yields noise that fails all three.

Decrypted blob layout:

| Offset | Size | Contents |
|---|---|---|
| 0 | 5 | magic `ECHO2` |
| 5 | 1 | version `0x02` |
| 6 | 4 | `init_state` = `0x7A3C91E5` (little endian) |
| 10 | 4 | `final_state` = `0xB601B363` (little endian) |
| 14 | 24 | the 24 six-bit checkpoints |
| 38 | 2 | sum16 of bytes 0-37 (little endian) |

This is a real gate. Without the Level 1 flag the binary holds no checkpoints, no initial state and no target, so Stage 1 cannot be attempted.

---

### Stage 1: The carrier key

Per-character update:

```c
s ^= (uint8_t)(ch ^ (uint8_t)(0x1F + 13*i));
s  = rotl32(s, 11);
s  = s * 0x5BD1E995u;
s ^= s >> 15;
s  = s + 0x9E3779B9u;
```

Every operation is bijective in `s`, and the character enters by XOR into the low byte, so the step is injective in `ch`. All ambiguity comes from the narrow comparison:

```c
checkpoint_of(s) == (s >> 19) & 0x3F
```

That is six bits out of thirty-two. After all 24 steps the **full** 32-bit state must equal `final_state`.

Measured behaviour (printed by `solve.py` on every run):

```text
survivors by depth: 3, 4, 5, 10, 19, 36, 48, 75, 113, 175, 276, 428, 651,
                    954, 1409, 2130, 3036, 4472, 6571, 9760, 14424, 21327,
                    31434, 46775
paths passing all 24 checkpoints : 46775
paths also matching final_state  : 1
```

- The checkpoints prune 95^24 (about 2.9 x 10^47) down to 46,775 paths, which is tractable.
- The digest selects exactly one. Expected false positives: 46775 / 2^32, about 1.1 x 10^-5.
- On the correct answer only **8 of 24** positions have a unique candidate; the other 16 carry two or three. A greedy left-to-right solver takes a wrong branch almost immediately.

**Solving approach:** reimplement the KDF and RC4, decrypt the 40-byte array with a key derived from the Level 1 flag, and confirm `ECHO2` plus the trailing sum. Then run a breadth- or depth-first search over printable ASCII (`0x20`-`0x7E`), advancing the state one byte at a time and keeping only branches whose six-bit slice matches that position's checkpoint (about 1.5 of 95 characters survive per step). Filter the 46,775 complete paths on `final_state`; one key remains.

**Carrier key:** `lock_sideband_at_1420mhz`

---

### Stage 2: The flag

The validated carrier key goes through the same KDF and RC4, decrypting `lock_payload[]`: 32 bytes, being 31 flag bytes plus a one-byte sum check. The flag exists in the binary only as ciphertext, and the checksum confirms correct decryption, so no `sensei{` prefix appears anywhere in the verifying code.

```bash
python3 solve.py
```

The reference solver recovers the carrier key and the flag, then runs the binary to confirm (about 7 seconds in plain CPython). Players can equally feed the recovered carrier key to the binary and let it print the flag; both routes are intended.

**Flag:** `sensei{phantom_carrier_decoded}`

Reached by supplying `sensei{dead_frequency_protocol}` at the first prompt and `lock_sideband_at_1420mhz` at the second.

---

## The Decoys, and Why Each Is Fair

Every decoy is labelled unverified in the output, so a careful player can rule it out without losing time.

| Decoy | Purpose | Why it is fair |
|---|---|---|
| `sensei{carrier_lock_restored}`, `sensei{sideband_echo_2024}` | Catch submit-the-first-string players; visible to `strings` | Printed under `Status: UNCONFIRMED -- rejected by carrier verification` |
| `legacy_checkpoint_of()` returning `(s >> 3) & 0x3F` | Punishes skimming which bits the live check uses | Marked `superseded` in the source and `--diag` output, never called from verification; wiring it up gives zero survivors within a few depths |

Nothing else is decorative: no dead table, no unused branch, no operation in the hot path that does not affect the result.

Two defects were fixed during authoring: the `--diag` handler once printed a slice of the real `init_state` (it now uses the synthetic `0xDEADBEEF`), and the blob checksum comparison read four bytes from a two-byte field, a two-byte out-of-bounds read.

---

## Fairness and Security Review

| Requirement | Status |
|---|---|
| Flag not hardcoded in plaintext | Ciphertext only; absent from the file by `strings` and raw byte search |
| No leak via symbols | Stripped; no `.symtab`, no debug sections |
| No leak via debug or error output | Every failure prints a fixed generic string |
| No leak via unused functions | One deprecated, labelled decoy |
| Per-byte checks do not reveal characters | 16 of 24 positions have multiple valid candidates |
| Candidates disambiguated by state-dependent logic | 46,775 checkpoint-valid paths reduce to 1 under the digest |
| No fake complexity | See decoys section |
| Solvable by static analysis | Static path end to end |
| Solvable by dynamic analysis | Prompts are separate; Stage 0 can be confirmed independently and the decrypted blob lifted from memory |
| No anti-debugging, no guessing | None present |
| Not claimed uncrackable | The recipe is above |

**Known, accepted properties:**

- A player who already holds the carrier key does not need the Level 1 flag to decrypt the payload. The Level 1 gate protects Stage 1, which is the part that matters.
- All algorithm constants (`0x5BD1E995`, `0x9E3779B9`, rotate/shift amounts, the `>> 19` slice) are visible in the disassembly. The challenge is understanding the construction, not finding a hidden constant.
- RC4 is used as a keystream, not as security; it was chosen because it is recognisable and easy to reimplement.
- The carrier key is memorable enough that leaking it in a hint channel would end the challenge. Treat it as secret.

---

## References

- `file`, `strings`, `readelf`, `objdump` (GNU binutils)
- Ghidra: https://ghidra-sre.org/
- Previous challenge in the series: *Echoes: Dead Frequency*

---

> "One position cannot tell you its character; the chain can."

> darkbyte@cybersensei-EH
