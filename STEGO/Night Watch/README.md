# The Night Watch

| Field | Details |
|---|---|
| **Category** | `Steganography` |
| **Difficulty** | `Hard` |
| **Points** | `450 pts` |
| **Author** | `darkbyte` |
| **Flag** | `sensei{not_in_a_line_but_in_the_walk}` |


Every command below is runnable and every output is real, captured from the
shipped build against the actual tools (exiftool, binwalk, zsteg, strings).



## The frame

One PNG, `night-watch.png`, a dark synthetic street-camera frame. The challenge
is built so the reflex steganography toolchain all *fires* — and every tool
hands back a decoy or a fragment, never the flag.

## Step 1: Run the obvious tools, and read them for what they are

**exiftool** — a flag in the Comment, and a block of frame metadata:

```text
Comment     : sensei{the_mast_camera_logged_nothing}
Description : Ithaca Harbour mast camera -- Night Watch patrol frame.
Software    : NightWatch Recorder 3.1
Watch       : watch no. 288361, mast 7, bearing 170, lamp 4100K, gain 12
```

**binwalk** — an appended ZIP, the "recovered reel":

```text
756132   0xB89A4   Zip archive data, ... name: recovered_reel/flag.txt
```

whose `flag.txt` is `sensei{the_appended_reel_is_a_decoy}`.

**zsteg -a** — two more things in the LSB planes:

```text
b1,g,lsb,xy  .. text: "sensei{the_green_channel_is_a_dead_end}"
b1,r,lsb,xy  .. text: "NIGHTWATCH v1 // the flag is not in a line. blue channel
                       LSB, visited in order idx=(a*i+b) mod N, a=100003,
                       b = the watch number in the frame metadata, bits MSB-first.
                       de-xor each byte j with SHA256('nightwatch|'+b+'|'+j//32)[j%32].
                       header NWS\x01 + uint16 length confirms b. exif/zip/green are decoys."
```

So the tools gave you **three flags and a paragraph**. Three of those four
things are traps — two of them *say so*. The paragraph is the real spec.

## Step 2: Understand why zsteg cannot just read it

The spec is blunt: *the flag is not in a line.* The real payload lives in the
blue-channel LSB, but the bits are written at pixel positions

```text
idx(i) = (a * i + b) mod N
```

for the i-th payload bit, with `a = 100003` and `N = 800*600 = 480000`. Because
`a` is coprime to `N`, this is a permutation of the pixels — consecutive payload
bits land scattered across the whole image. Every automated stego scanner reads
bit-planes in *linear* orders (row-major, column-major, a few channel
interleavings). A permuted embedding is invisible to all of them: the blue LSB
reads as noise. That is the whole reason the flag survived four tools.

## Step 3: Find b, and let the magic confirm it

`b` is "the watch number in the frame metadata." The `Watch` field has several
numbers — `288361, 7, 170, 4100, 12` — and you do not have to guess which. The
spec says the recovered stream begins with the magic `NWS\x01`; walk the blue
LSB for each candidate and the right `b` is the one that produces it:

```text
b = 288361  ->  magic NWS\x01, payload length 37
```

No other candidate yields the magic. There is no point in the solve where you
are guessing — the frame tells you when you are right.

## Step 4: Walk, de-XOR, read

Read `(6 + length)` bytes' worth of bits from the permuted positions, XOR each
byte `j` with `SHA256(b"nightwatch|" + str(b) + b"|" + str(j // 32))[j % 32]`,
drop the 6-byte header, and the flag is there.

```bash
python3 solve.py --image night-watch.png
```

```text
[4] FLAG: sensei{not_in_a_line_but_in_the_walk}
```

## Step 5: Confirm the tools never had it

```text
exiftool / strings / binwalk / zsteg do not surface the real flag
every sensei{...} the standard tools DO surface:
    sensei{the_appended_reel_is_a_decoy}
    sensei{the_green_channel_is_a_dead_end}
    sensei{the_mast_camera_logged_nothing}
```

The real flag is in none of them, and it is not in the raw bytes either.

## The complete solver

`solve.py` in full, so this document stands alone. Needs only numpy and Pillow
to read the PNG; the extraction is standard library.

```bash
python3 solve.py --image night-watch.png
```

<!-- BEGIN EMBEDDED SOLVER: regenerate with solution/embed_solver.py -->
```python
#!/usr/bin/env python3
"""Reference solver for THE NIGHT WATCH.

The standard tools all fire, and all of them lie or hand you a fragment:

    exiftool   -> a decoy flag in the Comment, and the "watch number"
    binwalk    -> an appended ZIP with a decoy flag
    zsteg      -> a decoy flag in the GREEN LSB, and in the RED LSB the spec:

      "the flag is not in a line. blue channel LSB, visited in order
       idx = (a*i + b) mod N, a=100003, b = the watch number in the metadata,
       bits MSB-first; de-xor byte j with SHA256('nightwatch|'+b+'|'+j//32)[j%32];
       header NWS\\x01 + uint16 length confirms b."

So the real payload is in the BLUE LSB but not in reading order -- it is walked
by an affine permutation keyed on b, which is why zsteg (linear scans only) sees
noise. The job is to read the spec, pick b out of the metadata numbers, and
implement the walk. The magic header tells you when b is right, so there is no
guessing.

    python3 solve.py [--image night-watch.png]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

import numpy as np
from PIL import Image

MAGIC = b"NWS\x01"


def find_image(explicit=None):
    cands = ([explicit] if explicit else []) + [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "night-watch.png"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source", "build", "night-watch.png"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "player", "night-watch.png"),
        "night-watch.png",
        os.path.join(os.getcwd(), "night-watch.png"),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return None


def keystream(b: int, n: int) -> bytes:
    out = bytearray()
    blk = 0
    while len(out) < n:
        out += hashlib.sha256(b"nightwatch|" + str(b).encode() + b"|" + str(blk).encode()).digest()
        blk += 1
    return bytes(out[:n])


def read_linear(flat, channel, nbits):
    bits = (flat[:nbits, channel] & 1).tolist()
    return bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(nbits // 8))


def read_walk(flat, channel, a, b, N, nbits):
    idx = (a * np.arange(nbits) + b) % N
    bits = (flat[idx, channel] & 1).tolist()
    return bytes(sum(bits[i * 8 + k] << (7 - k) for k in range(8)) for i in range(nbits // 8))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image")
    args = ap.parse_args()

    path = find_image(args.image)
    if path is None:
        print("could not find night-watch.png; pass --image")
        return 1

    im = Image.open(path)
    meta = dict(im.text) if hasattr(im, "text") else {}
    arr = np.array(im.convert("RGB"))
    flat = arr.reshape(-1, 3)
    N = flat.shape[0]
    print("image  : %s (%d pixels)" % (path, N))

    # 1. the breadcrumb in the red LSB
    red = read_linear(flat, 0, 2048)
    spec = red.split(b"\x00")[0].decode("latin-1", "replace")
    print("\n[1] red-channel LSB breadcrumb:")
    print("    " + spec[:200])

    a_match = re.search(r"a=(\d+)", spec)
    a = int(a_match.group(1)) if a_match else 100003
    print("    -> a = %d" % a)

    # 2. candidate b values: every integer in the tEXt metadata
    nums = []
    for v in meta.values():
        nums += [int(x) for x in re.findall(r"\d+", v)]
    nums = [n for n in dict.fromkeys(nums) if 0 < n < N]
    print("\n[2] metadata integers to try as b: %s" % nums)

    # 3. the magic header picks the right b with no guessing
    print("\n[3] walking the blue LSB for each candidate until the magic appears")
    b = None
    for cand in nums:
        head = read_walk(flat, 2, a, cand, N, 48)
        head = bytes(x ^ y for x, y in zip(head, keystream(cand, 6)))
        if head[:4] == MAGIC:
            b = cand
            length = int.from_bytes(head[4:6], "big")
            print("    b = %d  ->  magic NWS\\x01, payload length %d" % (b, length))
            break
        print("    b = %d  ->  no magic" % cand)
    if b is None:
        print("    FAILED: no candidate produced the magic")
        return 1

    # 4. recover the flag
    total = (6 + length) * 8
    body = read_walk(flat, 2, a, b, N, total)
    body = bytes(x ^ y for x, y in zip(body, keystream(b, 6 + length)))
    flag = body[6:6 + length]
    print("\n[4] FLAG: %s" % flag.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
<!-- END EMBEDDED SOLVER -->

Expected output:

<!-- BEGIN SOLVER OUTPUT -->
```text
image  : /home/robert/ctf/stego/night-watch/organizer/source/build/night-watch.png (480000 pixels)

[1] red-channel LSB breadcrumb:
    NIGHTWATCH v1 // the flag is not in a line. blue channel LSB, visited in order idx=(a*i+b) mod N, a=100003, b = the watch number in the frame metadata, i from 0, bits MSB-first. de-xor each byte j wit
    -> a = 100003

[2] metadata integers to try as b: [3, 1, 288361, 7, 170, 4100, 12]

[3] walking the blue LSB for each candidate until the magic appears
    b = 3  ->  no magic
    b = 1  ->  no magic
    b = 288361  ->  magic NWS\x01, payload length 37

[4] FLAG: sensei{not_in_a_line_but_in_the_walk}
```
<!-- END SOLVER OUTPUT -->

## Final answer

```text
sensei{not_in_a_line_but_in_the_walk}
```

## The decoys, and why each one is fair

| decoy | surfaced by | why it is fair |
|---|---|---|
| `sensei{the_mast_camera_logged_nothing}` | exiftool, strings | metadata is the first place an investigator should expect to be lied to; it confirms nothing |
| `sensei{the_appended_reel_is_a_decoy}` | binwalk | the flag text names itself a decoy |
| `sensei{the_green_channel_is_a_dead_end}` | zsteg | the flag text names itself a dead end |
| the fresh, non-repeating "watch number" among other numbers | exiftool | not a decoy but a *lure to think*: the right one is confirmed by the magic header, so trying them costs nothing and teaches nothing false |

The real flag carries a magic header that the decoys cannot fake. That is the
line between signal and trap, and it is checkable by the player.

## Lessons

**The first tool's answer is a hypothesis, not a result.** exiftool, binwalk and
zsteg are triage, and triage on an adversarial artefact returns what the author
wanted the tool to return. Three "flags" fell out in the first five minutes and
all three were planted. Treat every automated hit as "someone chose to put this
here," and ask why.

**Automated stego scanners only see linear embeddings.** zsteg, stegsolve and
their kin enumerate bit-planes, channels and a handful of traversal orders. A
keyed permutation of the pixel order — one extra line in the embedder — steps
entirely outside what they scan, while still being plain LSB that a human can
extract once they know the order. "zsteg found nothing" means "it is not linear,"
not "there is nothing there."

**A good hidden channel describes itself to the patient and nothing to the hasty.**
The frame carried its own complete spec, in a bit-plane the hasty never open.
Fair hard challenges are not the ones that hide the method; they are the ones
that make you work to read the method and then implement it.

**Build a self-check in, and you never have to guess.** The magic header turned
"which of these numbers is the key?" from a guessing game into a decision with a
right answer you can verify. When you design, or attack, a scheme, the presence
of a validator is what separates reasoning from brute force.
>    darkbyte | CYBERSENSEI-EH
