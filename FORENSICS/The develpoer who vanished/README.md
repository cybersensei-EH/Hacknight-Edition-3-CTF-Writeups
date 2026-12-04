# The Developer Who Vanished

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Group**          | `CYBERSENSEI-EH`                     |
| **Category**       | `Forensics` (Stego → Git forensics → Crypto) |
| **Difficulty**     | `Hard` (3-stage chain)               |
| **Points**         | `800 pts` (200 + 250 + 350)          |
| **Author**         | `steve`                             |
| **Flag**           | `sensei{REDACTED}` (×3)              |

---

## Synopsis

The Hacknight 3.0 finale. Amani Otieno stopped showing up to standup, and the last trace is a social post image. **Stage 1:** a message is hidden in the least significant bits of the image's pixels. It holds flag 1 and the path of a git bundle on the team's challenge instance. **Stage 2:** the bundle's `main` branch looks dull, but a second branch added and then deleted `plan.md` and `final.enc`. The deleted plan holds flag 2 and instructions. **Stage 3:** the passphrase is stored reversed in an annotated tag's message. Reversing it and decrypting `final.enc` with OpenSSL reveals Amani's final message and flag 3.

| Stage | Name | Technique | Points |
|:-----:|------|-----------|:------:|
| 1 | Last Post | LSB steganography | 200 |
| 2 | The Journal | Hidden branch + deleted file in git history | 250 |
| 3 | The Key | Annotated tag message + AES-256-CBC (OpenSSL) | 350 |

---

## Skills Required

- Basic Linux command line
- Basic `git` (clone, log, show)
- Running a Python script or using CyberChef

## Skills Learned

- How LSB steganography hides data in image pixels, and finding it with `zsteg`
- What a git bundle is, and why `git log` alone doesn't show everything
- Recovering deleted files from git history
- Reading annotated tag messages
- Decrypting OpenSSL `enc` files (`Salted__` header, PBKDF2)

---

## Environment Setup

Stages 2 and 3 run on a per-team instance. It builds `journal.bundle` at startup with that team's flags and serves it over HTTP. To run one locally:

```bash
TEAM_ID=TEAM07 STAGE2_FLAG_BODY=g1t_h1st0ry_r3m3mb3rs STAGE3_FLAG_BODY=4m4n1_w4s_n3v3r_r34lly_g0n3 \
  docker compose up -d --build          # serves http://127.0.0.1:8080/drop/journal.bundle
```

Player tools:

```bash
sudo gem install zsteg            # stage 1 (or use CyberChef / the solver)
pip install pillow                # solver only
# git and openssl are preinstalled on Kali
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `zsteg` | Detect LSB-hidden data in PNG |
| `git` | Clone the bundle, list all refs, read deleted files and tags |
| `openssl` | Decrypt `final.enc` |
| `Python + Pillow` | Manual LSB extraction (solver) |

---

## Enumeration

### Initial Reconnaissance

Stage 1 gives a single image:

```bash
$ file last_post.png
last_post.png: PNG image data, 1080 x 1080, 8-bit/color RGB, non-interlaced
```

It looks like a normal social-media post. `exiftool` and `strings` show nothing unusual. The challenge text says Amani "left a trail", and the file is a **PNG**, which is lossless. PNG pixel values survive exactly, so it's a common carrier for LSB steganography (JPEG compression would destroy it).

### Analyzing Source / Challenge Files

```bash
$ zsteg last_post.png
...
b1,rgb,lsb,xy .. text: "sensei{l4st_s33n_1n_th3_p1x3ls} | next: /drop/journal.bundle on your challenge instance"
```

`b1,rgb,lsb,xy` means: 1 bit (the least significant) from each of R, G, B, pixels read in x-then-y order.

**Key observations so far:**

1. The image hides a text message in its pixel LSBs
2. The message holds flag 1 and points to the next stage: the path of a `.bundle` file on our challenge instance (host and port come from the CTF platform)

---

## Vulnerability Analysis

### Finding the Bug

The chain uses three "secrets that weren't":

```
Stage 1  pixel value 0b1011010|1   ← last bit replaced by message bit; colour change is ±1/255, invisible
Stage 2  git rm plan.md            ← removes the file from the latest commit only; the
                                     previous commit still stores it in full
Stage 3  git tag -a v0.1-beta -m "... pudnats_erofeb_iahc"
                                   ← the passphrase is published in the repo, only reversed
```

**Root cause:** Data hidden in plain sight: in pixels, in git history, and in tag metadata. None of it was removed or truly protected.

---

## Exploitation

### Step 1: Last Post (LSB steganography)

Each pixel has three 8-bit channels. Changing the lowest bit changes a colour value by at most 1, which the eye can't see. Reading bit 0 of R, G, B for each pixel (left to right, top to bottom) and grouping the bits into bytes rebuilds the message, which ends at a NUL byte.

```python
from PIL import Image
im = Image.open("last_post.png").convert("RGB")
bits = [c & 1 for y in range(im.height) for x in range(im.width) for c in im.getpixel((x, y))]
data = bytes(int("".join(map(str, bits[i:i+8])), 2) for i in range(0, 8000, 8))
print(data.split(b"\x00")[0].decode())
```

```
sensei{l4st_s33n_1n_th3_p1x3ls} | next: /drop/journal.bundle on your challenge instance
```

CyberChef alternative: **Extract LSB** with colour pattern `R, G, B` and bit `0`.

**Flag 1:** `sensei{l4st_s33n_1n_th3_p1x3ls}`

### Step 2: The Journal (git forensics)

A `.bundle` is an entire git repository packed into one file. Download it from the instance at the path from stage 1, then clone it like a remote:

```bash
$ wget http://<instance-host>:<port>/drop/journal.bundle
$ git clone journal.bundle journal && cd journal
$ git log --oneline
bec6860 journal: receipts working
9e5395a start journal
$ cat README.md
# safipos-journal
Personal dev journal for the SafiPOS receipts work. Nothing interesting here.
```

**Dead end:** `main` really is dull: a README and a two-line `src/receipt.py`. Plain `git log` only shows the **current** branch, though. List everything:

```bash
$ git branch -a
* main
  remotes/origin/HEAD -> origin/main
  remotes/origin/main
  remotes/origin/wip/escape

$ git log --all --oneline --stat
6fc5dc6 remove plan, too risky to keep
 final.enc | Bin 192 -> 0 bytes
 plan.md   |   9 ---------
e4880c1 add plan
 final.enc | Bin 0 -> 192 bytes
 plan.md   |   9 +++++++++
bec6860 journal: receipts working
9e5395a start journal
```

(The `main` hashes are the same on every instance. The two `wip/escape` hashes differ per team and per restart, because `final.enc` is encrypted with a fresh salt each time.)

The branch `wip/escape` added `plan.md` and `final.enc`, then deleted them. Deleting a file only affects later commits: the commit before the deletion (`wip/escape~1`) still has both files.

```bash
$ git show origin/wip/escape~1:plan.md
# plan

Leaving the trail for whoever is good enough to follow it.

progress check: sensei{TEAM07_g1t_h1st0ry_r3m3mb3rs}

final.enc
- openssl enc -d -aes-256-cbc -pbkdf2 -in final.enc
- passphrase: the note I left on the beta release, read it backwards
```

**Flag 2:** `sensei{TEAM07_g1t_h1st0ry_r3m3mb3rs}` (team-specific)

### Step 3: The Key (annotated tag + OpenSSL)

The plan says the passphrase is "the note I left on the beta release, read it backwards". In git, releases are marked with **tags**, and *annotated* tags carry a message:

```bash
$ git tag -n3
v0.1-beta       SafiPOS receipts beta.

    (note to self, in case I forget: pudnats_erofeb_iahc)

$ echo pudnats_erofeb_iahc | rev
chai_before_standup
```

Extract the deleted ciphertext and check what it is:

```bash
$ git show origin/wip/escape~1:final.enc > final.enc
$ head -c 8 final.enc
Salted__
```

`Salted__` is the header `openssl enc` writes when it derives the key from a password (8-byte salt follows). The plan already gives the exact command:

```bash
$ openssl enc -d -aes-256-cbc -pbkdf2 -in final.enc -pass pass:chai_before_standup
You found me.

I was never lost. I just took leave and wanted to see who could follow the trail.
See you at the next standup.  Amani

sensei{TEAM07_4m4n1_w4s_n3v3r_r34lly_g0n3}
```

**Dead end:** leaving out `-pbkdf2` gives `bad decrypt`. The file was encrypted with PBKDF2 key derivation, and OpenSSL's default (legacy EVP_BytesToKey) derives a different key.

### Getting the Flag

```bash
$ python3 solve.py --host 127.0.0.1 --port 8080
[*] Stage 1 hidden message: sensei{l4st_s33n_1n_th3_p1x3ls} | next: /drop/journal.bundle on your challenge instance
[+] Flag 1: sensei{l4st_s33n_1n_th3_p1x3ls}
[*] Downloading http://127.0.0.1:8080/drop/journal.bundle
[*] All commits:
6fc5dc6 remove plan, too risky to keep
e4880c1 add plan
bec6860 journal: receipts working
9e5395a start journal

[+] Flag 2: sensei{TEAM07_g1t_h1st0ry_r3m3mb3rs}
[*] Tag note pudnats_erofeb_iahc reversed -> chai_before_standup
[+] Flag 3: sensei{TEAM07_4m4n1_w4s_n3v3r_r34lly_g0n3}
```

**Output:**

```
sensei{l4st_s33n_1n_th3_p1x3ls}                 ← global
sensei{TEAM07_g1t_h1st0ry_r3m3mb3rs}            ← per team
sensei{TEAM07_4m4n1_w4s_n3v3r_r34lly_g0n3}      ← per team
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""
Challenge : The Developer Who Vanished (3-stage chain)
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : Forensics (stego -> git forensics -> crypto)
Author    : @steve

Solves all three stages end to end:
  1. LSB stego in last_post.png      -> flag 1 + bundle path
  2. Hidden branch / deleted file    -> flag 2 + decryption instructions
  3. Annotated tag note, reversed    -> passphrase -> openssl -> flag 3

Needs Pillow, git and openssl. Stage 1 gives a path; the bundle is fetched
from that path on your challenge instance.

Usage: python3 solve.py --host 127.0.0.1 --port 8080 [--png last_post.png]
       python3 solve.py --bundle journal.bundle         # offline, local bundle
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

from PIL import Image

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
ap.add_argument("--png", default="../dist/last_post.png")
ap.add_argument("--bundle", help="use a local journal.bundle instead of the instance")
ARGS = ap.parse_args()
PNG, BUNDLE = ARGS.png, ARGS.bundle
FLAG_RE = re.compile(r"sensei\{[^}]+\}")


def git(repo, *args, binary=False):
    out = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout
    return out if binary else out.decode()


def stage1():
    """Read bit 0 of R, G, B for each pixel, row by row, until a NUL byte."""
    im = Image.open(PNG).convert("RGB")
    bits, data = [], bytearray()
    for y in range(im.height):
        for x in range(im.width):
            bits += [c & 1 for c in im.getpixel((x, y))]
        while len(bits) >= 8:
            byte = int("".join(map(str, bits[:8])), 2)
            bits = bits[8:]
            if byte == 0:
                msg = data.decode()
                print(f"[*] Stage 1 hidden message: {msg}")
                print(f"[+] Flag 1: {FLAG_RE.search(msg).group()}")
                return re.search(r"next:\s*(\S+)", msg).group(1)   # '/drop/journal.bundle'
            data.append(byte)
    sys.exit("[-] No terminator found")


def stage2(path, work):
    bundle = BUNDLE
    if bundle is None:
        bundle = os.path.join(work, "journal.bundle")
        url = f"http://{ARGS.host}:{ARGS.port}{path}"
        print(f"[*] Downloading {url}")
        urllib.request.urlretrieve(url, bundle)

    repo = os.path.join(work, "journal")
    subprocess.run(["git", "clone", "-q", bundle, repo], check=True)
    print("[*] All commits:\n" + git(repo, "log", "--all", "--oneline"))

    # The deleted files still exist in the commit before the deletion.
    plan = git(repo, "show", "origin/wip/escape~1:plan.md")
    print(f"[+] Flag 2: {FLAG_RE.search(plan).group()}")
    return repo


def stage3(repo, work):
    # Annotated tag messages are where release notes live.
    notes = git(repo, "tag", "-n9")
    reversed_note = re.search(r"forget:\s*(\S+)\)", notes).group(1)
    passphrase = reversed_note[::-1]
    print(f"[*] Tag note {reversed_note} reversed -> {passphrase}")

    enc = os.path.join(work, "final.enc")
    with open(enc, "wb") as f:
        f.write(git(repo, "show", "origin/wip/escape~1:final.enc", binary=True))

    plain = subprocess.run(
        ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-in", enc, "-pass", f"pass:{passphrase}"],
        capture_output=True, text=True, check=True).stdout
    print(f"[+] Flag 3: {FLAG_RE.search(plain).group()}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        path = stage1()
        repo = stage2(path, work)
        stage3(repo, work)
```

---

## Mitigation / Lessons Learned

- **Stage 1: Vulnerability:** `CWE-200 — Exposure of Sensitive Information` (covert channel in image data)
  **Fix:** For defenders, re-encode or strip images at the boundary (most social platforms already recompress, which destroys LSB data). Check suspicious PNGs with `zsteg`/`stegseek`.
- **Stage 2: Vulnerability:** `CWE-540 — Inclusion of Sensitive Information in Source Code` (secrets in git history)
  **Fix:** Never commit secrets. If one is committed, deleting the file is not enough: rewrite history (`git filter-repo`), force-push, and **rotate the secret**, because every existing clone still has it. Scan pushes with `gitleaks` or `trufflehog`.
- **Stage 3: Vulnerability:** `CWE-257 — Storing Passwords in a Recoverable Format`
  **Fix:** Store passphrases in a password manager or secret store, never in repo metadata. Reversing a string is not protection.
- **Takeaways:**
  - When investigating a repo, always run `git log --all`, `git branch -a` and `git tag -n`.
  - Lossless formats (PNG, BMP, WAV) are where LSB stego lives. JPEGs from chat apps won't carry it.
  - Recognise file headers: `Salted__` means `openssl enc` with a password.

---

## References

- [zsteg](https://github.com/zed-0xff/zsteg): PNG/BMP steganography detection
- [git-bundle documentation](https://git-scm.com/docs/git-bundle)
- [git-tag documentation](https://git-scm.com/docs/git-tag): annotated tags
- [openssl-enc documentation](https://docs.openssl.org/master/man1/openssl-enc/): `-pbkdf2` and the `Salted__` header
- [GitHub: Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

---

> *"Amani never vanished. Amani just committed, and git never forgets."*
>
>        steve | CYBERSENSEI-EH
