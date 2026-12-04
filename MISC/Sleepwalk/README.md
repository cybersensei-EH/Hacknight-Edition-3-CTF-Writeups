# Sleepwalk

| Field          | Details                                    |
|----------------|--------------------------------------------|
| **Group**      | `CYBERSENSEI-EH`                           |
| **Category**   | `Misc` (malware analysis, static)          |
| **Difficulty** | `Easy`                                     |
| **Points**     | `200 pts`                                  |
| **Author**     | `@enc0der`                          |
| **Flag**       | `sensei{upx_1s_n0t_pr0t3ct10n}`                         |

---

## Synopsis

A fake "Word security update" that AV flagged as packed. The file is a harmless
Windows binary wrapped in UPX, and once you peel the packer there is a second
layer: a hex blob XOR'd with a key that sits next to the decoder loop.

Nothing needs to be executed.

## Skills Required

- Basic Python
- What a packer is and why it exists
- Reading section names

## Skills Learned

- Identifying UPX and unpacking with `upx -d`
- Why "unpacked" is not the same as "analysed"
- Recovering a repeating XOR key from surrounding strings

## Environment Setup

```bash
# you are given these two files:
#   winword_update.exe
#   README_CASE.txt

# upx is the only tool you need beyond strings/xxd
sudo apt install upx-ucl      # or: pacman -S upx / brew install upx
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `file` | confirm PE |
| `strings` | look for markers |
| `upx -d` | unpack |
| `xxd` | inspect sections |
| `python3` | XOR decode |

---

## Enumeration

### Initial Reconnaissance

```
$ file winword_update.exe
winword_update.exe: PE32+ executable (console) x86-64, for MS Windows
```

```
$ strings -a winword_update.exe | head -5
...
(almost nothing useful -- the packer compressed it away)
```

Notice what is **missing**: the payload strings are gone. UPX compressed them
into its own stub, so `strings` on the packed file returns almost nothing.

```
$ upx --version >/dev/null && python3 -c "
import struct
b=open('winword_update.exe','rb').read()
e=struct.unpack_from('<I',b,0x3C)[0]; n=struct.unpack_from('<H',b,e+6)[0]
opt=struct.unpack_from('<H',b,e+20)[0]; base=e+24+opt
for i in range(n):
    o=base+i*40; print(b[o:o+8].rstrip(b'\x00').decode())
"
UPX0
UPX1
UPX2
```

Three UPX sections = packed.

### Analysing the File

```
$ cp winword_update.exe work.exe
$ upx -d work.exe
                       Ultimate Packer for eXecutables
     23552 <-      8192   34.78%    win64/pe     work.exe
Unpacked 1 file.
```

Now `strings` shows the picture:

```
$ strings -a work.exe | grep -Ei 's3cr3t|[0-9a-f]{40}'
S3CR3T
1b7c4f11...
```

Two things appear: a short ASCII key, and one long unlabelled hex run.

## Vulnerability Analysis

### Finding the Bug

Two layers, both weak:

1. The packer is UPX with default settings — `upx -d` restores the original
   image exactly, including the strings the packer hid.
2. The payload is a **repeating XOR** with a 6-byte ASCII key that is stored
   in the same binary, next to the decoder routine.

```c
/* the template, annotated */
static const unsigned char g_key[] = { 'S','3','C','R','3','T' };
static void decode(unsigned char *buf, unsigned int len) {
    for (unsigned int i = 0; i < len; i++)
        buf[i] ^= g_key[i % (sizeof(g_key) - 1)];
}
```

**Root cause:** obfuscation with a key that ships alongside the ciphertext.

---

## Exploitation

### Step 1: Unpack

```bash
$ upx -d work.exe
```

### Step 2: Find the blob and the key

```python
import re
raw = open("work.exe", "rb").read()
blob = bytes.fromhex(max(re.findall(rb"[0-9a-f]{40,}", raw), key=len).decode())
key  = b"S3CR3T"
print(len(blob), key)
```

```
50 b'S3CR3T'
```

### Step 3: Decrypt

```python
plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob)).decode()
print(plain)
```

```
sync
c2_port=8443
sensei{...}
```

### Getting the Flag

```python
print(re.search(r"sensei\{[^}]+\}", plain).group(0))
```

**Output:**

```
[+] flag : sensei{upx_1s_n0t_pr0t3ct10n_3ith3r}
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""Challenge 02 - sleepwalk."""
import argparse, os, re, shutil, subprocess, tempfile, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
args = ap.parse_args()

work = tempfile.mkdtemp()
target = os.path.join(work, "s.exe")
with urllib.request.urlopen("http://%s:%d/winword_update.exe"
                            % (args.host, args.port)) as r, open(target, "wb") as f:
    shutil.copyfileobj(r, f)

subprocess.run(["upx", "-d", "-q", target], check=True,
               capture_output=True, text=True)
raw = open(target, "rb").read()

blob = bytes.fromhex(max(re.findall(rb"[0-9a-f]{40,}", raw), key=len).decode())
key = b"S3CR3T"
plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob)).decode()
print(re.search(r"sensei\{[^}]+\}", plain).group(0))
```

---

## Mitigation / Lessons Learned

- **CWE-321 / CWE-327** — hardcoded key, broken obfuscation
- **Detection:** UPX section names, unusual section count, high entropy, and a
  tiny import table are all packer indicators.
- **Defender takeaway:** unpack first, then re-run every static check. Many AV
  engines already do this — which is why the sample was flagged, not stopped.

## References

- [UPX](https://upx.github.io/) — `-d` is a documented, supported operation
- [PE section names](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#section-table-section-headers)

---

> *"Packing hides the file from the scanner, not from you."*
>
> — `@enc0der` | CYBERSENSEI-EH
