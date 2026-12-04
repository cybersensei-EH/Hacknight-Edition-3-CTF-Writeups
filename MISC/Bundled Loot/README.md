# Bundled Loot

| Field          | Details                                    |
|----------------|--------------------------------------------|
| **Group**      | `CYBERSENSEI-EH`                           |
| **Category**   | `Misc` (malware analysis, static)          |
| **Difficulty** | `Medium`                                   |
| **Points**     | `300 pts`                                  |
| **Author**     | `@enc0der`                                 |
| **Flag**       | `sensei{z1pcrypt0_kn0wn_pl41nt3xt_w1n}`                         |

> Inspired by the classic "Bundle of Joy" ZipCrypto/Store known-plaintext
> walkthrough. The story, artefacts, generator and solver here are original.

---

## Synopsis

An infostealer bundled a customer file share into a password protected archive
and pushed it to a staging host. The operator is gone, no wordlist works.

The archive does not need the password. It is ZipCrypto with the **Store**
method, and one entry is a stock Windows `hosts` file whose contents you can
predict byte for byte. That is enough for `bkcrack` to recover the keys.

Then there is a second layer — one that does *not* fall to the same trick.

## Skills Required

- Reading a ZIP central directory
- Comfort with the command line
- Understanding what "known plaintext" means

## Skills Learned

- The difference between ZipCrypto and AES, and between Store and Deflate
- `bkcrack` workflow: recover keys → decrypt / recover password / re-encrypt
- Why the compression method decides whether the attack is possible
- Deriving a secondary secret from already-recovered material

## Environment Setup

```bash
# you are given these two files:
#   loot_bundle.zip
#   README_CASE.txt

# bkcrack (build from source; it is a single static binary)
git clone https://github.com/kimci86/bkcrack
cd bkcrack && mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release .. && make -j"$(nproc)"
sudo install -m755 src/cli/bkcrack /usr/local/bin/
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `bkcrack -L` | list entries, encryption and compression method |
| `bkcrack -C/-c/-p/-o` | known-plaintext attack |
| `bkcrack -k -D` | decrypt with recovered keys |
| `unzip` / `7z` | extract and verify |

---

## Enumeration

### Initial Reconnaissance

```
$ file loot_bundle.zip
Zip archive data, at least v2.0 to extract
```

```
$ bkcrack -L loot_bundle.zip
Index Encryption Compression CRC32    Uncompressed  Packed size Name
----- ---------- ----------- -------- ------------ ------------ ----------------
    0 ZipCrypto  Store       24571c08          857          869 etc/hosts
    1 ZipCrypto  Store       828c2d46          121          133 etc/networks
    2 ZipCrypto  Store       eda6f6aa           85           97 etc/protocols
    3 ZipCrypto  Store       d61968aa          348          360 passwords.txt
    4 ZipCrypto  Store       4fe677f2        21504        21516 KestrelDocSync.exe
    5 ZipCrypto  Store       ac5a1ee9         1162         1174 OLD_KEYS.BAK.zip
```

**This table is the whole challenge.** Every entry is:

- `ZipCrypto` — traditional PKWARE encryption, not AES
- `Store` — **not compressed**, so the ciphertext is the plaintext XOR a
  keystream

That second point is the hinge. With Deflate the ciphertext is compressed
bytes, and your known plaintext no longer lines up with a known offset.

### Analysing the Contents

The bundle contains `etc/hosts`. A stock Windows `hosts` file begins with:

```
# Copyright (c) 1993-2009 Microsoft Corp.
```

That is public OS knowledge — you do not need the sample to know it. Because
the entry is *stored*, those bytes sit at offset 0 of the plaintext.

## Vulnerability Analysis

### Finding the Bug

ZipCrypto is a stream cipher driven by three internal 32-bit keys, seeded from
the password. If you know 12+ bytes of plaintext at a known offset, the keys
can be solved for directly — **without knowing the password**. Password
strength is irrelevant.

```
ciphertext[i] = plaintext[i] XOR keystream(S[i])
```

**Root cause:** `CWE-327` — use of a broken/risky cryptographic algorithm.
The archive's protection depends entirely on the attacker not predicting
content, which is not a security property.

---

## Exploitation

### Step 1: Author the known plaintext

Only the first 42 bytes are needed; more is faster.

```bash
$ printf '# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n' > kp.txt
```

### Step 2: Recover the internal keys

```bash
$ bkcrack -C loot_bundle.zip -c 'etc/hosts' -p kp.txt -o 0
```

```
[bkcrack 1.8] Found a solution. Stopping.
Keys
843a8b81 12968aba f5b0d9e0
```

Takes ~20–45 s on a modern box (8 threads). Fewer plaintext bytes = much longer.

### Step 3a: Decrypt the archive (no password known)

```bash
$ bkcrack -C loot_bundle.zip -k 843a8b81 12968aba f5b0d9e0 -D decrypted.zip
$ unzip -o decrypted.zip -d out
$ cat out/passwords.txt
```

### Step 3b: Or recover the real password

Because the password is alphanumeric (`?a`), the search is instant:

```bash
$ bkcrack -k 843a8b81 12968aba f5b0d9e0 -r 9..12 '?a'
Password
as bytes: 48 30 73 74 46 31 6c 33 73
as text: H0stF1l3s
```

### Step 3c: Or re-encrypt under your own password

```bash
$ bkcrack -C loot_bundle.zip -k 843a8b81 12968aba f5b0d9e0 -U mine.zip mypassword
```

All three paths work; the writeup shows 3a because it needs nothing from the
password at all.

### Getting the Flag

```
$ cat out/passwords.txt
# horizon-migration credential export
# exported by: j.okonkwo  host: fileserver.corp.local
# ticket OPS-4471 - do not commit

vault.internal.kestrel.io / svc-migrate / W0w-P4ssw0rd
fileserver.corp.local    / o.kestrel   / Tr0ub4dor&3

# ops note: the real loot is in the .bak, this export is decoy bait

loot=sensei{...}
```

**Output:**

```
[+] flag : sensei{z1pcrypt0_kn0wn_pl41nt3xt_w1n}
```

#### The second layer (optional bonus)

The decoy credentials `W0w-P4ssw0rd` and `Tr0ub4dor&3` open nothing: verified.
But `OLD_KEYS.BAK.zip` is worth a look, because the *outer* entry that holds it
is stored, so you already have the nested archive.

```
$ bkcrack -L out/OLD_KEYS.BAK.zip
    0 ZipCrypto  Deflate    ... README.txt
    1 ZipCrypto  Deflate    ... objective.txt
```

**Deflate: the same attack cannot work here.** This is the pedagogical point:
bkcrack needs predictable bytes at a known offset *in the compressed stream*.
Compression destroys that alignment.

The intended path is to read `README.txt` (visible because the outer entry was
stored) and derive the password from material you already have:

| Piece | Source | Value |
|-------|--------|-------|
| org name | `vault.internal.kestrel.io` in `passwords.txt` | `kestrel` |
| ticket prefix | `ticket OPS-4471` | `ops` |
| migration year | the case ticket: `2024 migration wave` | `2024` |

```
kestrel + ops + 2024 = kestrelops2024
```

```
$ unzip -P kestrelops2024 out/OLD_KEYS.BAK.zip -d nested
```

If you are waiting on bkcrack for the inner archive, you are on the wrong path.

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""Challenge 05 - bundled_loot."""
import argparse, os, re, shutil, subprocess, tempfile, urllib.request

KNOWN_PLAINTEXT = b"# Copyright (c) 1993-2009 Microsoft Corp.\n"

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
args = ap.parse_args()

work = tempfile.mkdtemp(prefix="solve05-")
archive = os.path.join(work, "loot_bundle.zip")
with urllib.request.urlopen("http://%s:%d/loot_bundle.zip"
                            % (args.host, args.port)) as r, open(archive, "wb") as f:
    shutil.copyfileobj(r, f)

plain = os.path.join(work, "kp.txt")
open(plain, "wb").write(KNOWN_PLAINTEXT)

out = subprocess.run(
    ["bkcrack", "-C", archive, "-c", "etc/hosts", "-p", plain, "-o", "0"],
    capture_output=True, text=True).stdout
keys = re.search(r"([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{8})", out).groups()
print("keys:", keys)

dec = os.path.join(work, "dec.zip")
subprocess.run(["bkcrack", "-C", archive, "-k", *keys, "-D", dec], check=True)
subprocess.run(["unzip", "-o", "-q", dec, "-d", work], check=True)

text = open(os.path.join(work, "passwords.txt")).read()
print(re.search(r"sensei\{[^}]+\}", text).group(0))
```

---

## Mitigation / Lessons Learned

- **CWE-327** — broken crypto; **CWE-311** — missing encryption of sensitive
  data at rest (ZipCrypto is not encryption you can rely on)
- **Fix:** use AES-256 (`zip -e -Z aes-256` / 7-Zip AES), or better, do not put
  secrets in archives at all. Password strength does not save ZipCrypto.
- **Detection:** older tools default to ZipCrypto "for compatibility". If you
  see `ZipCrypto` + `Store` in a `zipinfo` dump, assume the contents are
  recoverable.

## References

- [PKWARE APPNOTE §6.1](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) — traditional PKWARE encryption
- [bkcrack](https://github.com/kimci86/bkcrack) — the tool, its tutorial, and the `-r`/`-U` modes
- [Biham & Kocher, 1994](https://www.cs.technion.ac.il/users/wwwb/cgi-bin/tr-get.cgi/1994/CS/CS0884.pdf) — the original plaintext attack on PKZIP

---

> *"You cannot attack what you cannot predict; and you can predict a stock
> hosts file."*
>
> `@enc0der` | CYBERSENSEI-EH
