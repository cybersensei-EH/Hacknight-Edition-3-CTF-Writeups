# Phish Bait

| Field          | Details                                    |
|----------------|--------------------------------------------|
| **Group**      | `CYBERSENSEI-EH`                           |
| **Category**   | `Misc` (malware analysis, static)          |
| **Difficulty** | `Medium`                                   |
| **Points**     | `250 pts`                                  |
| **Author**     | `@enc0der`                                 |
| **Flag**       | `sensei{lnk_ch41n_d30bfusc4t3d}`                         |

---

## Synopsis

A mail gateway let a shortcut through because it targeted a **signed Windows
binary**. The payload is not in a dropped executable — it is in the shortcut's
arguments. Reconstruct the command line statically, decode the PowerShell, and
peel the layers off the script.

No Windows, no PowerShell, no execution required.

## Skills Required

- Reading a binary file format from a hex dump
- Base64 and UTF-16 basics
- Patient layer-by-layer decoding

## Skills Learned

- How a `.lnk` stores its target, arguments and icon
- That `powershell -Enc` is base64, not encryption
- Ordering obfuscation layers correctly

## Environment Setup

```bash
# you are given these two files:
#   Quarterly_Report_2024.lnk
#   README_CASE.txt
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `exiftool` | quickly confirm the shortcut fields |
| `strings -el` | dump UTF-16LE strings |
| `xxd` | raw structure inspection |
| `CyberChef / python3` | decode layers |

---

## Enumeration

### Initial Reconnaissance

```
$ file Quarterly_Report_2024.lnk
MS Windows shortcut, Item id list present, Has Description string,
Has Relative path, Has Working directory, Has command line arguments,
Icon number=0, Unicoded, Archive, ...
```

```
$ strings -el Quarterly_Report_2024.lnk
Quarterly_Report_2024.lnk
..\..\..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
C:\Windows\System32
-NoP -W Hidden -Enc JABrAD0AJwBwAGgAaQBzAGgAMgAwADIANAAnAAoA...
C:\Windows\System32\shell32.dll,70
```

Three things stand out:

1. The target is a **legitimate signed binary** (`powershell.exe`).
2. `-NoP -W Hidden` — no profile, hidden window.
3. `-Enc <base64>` — an encoded command.

### Analysing the Shortcut

The `.lnk` format (MS-SHLLINK) is: a fixed 0x4C-byte header with a flags field,
then optional structures. For analysis you only need the `StringData` block:

```python
HAS_IDLIST, HAS_NAME, HAS_REL, HAS_WORK, HAS_ARGS, HAS_ICON = 1, 4, 8, 16, 32, 64
# header: size(4) clsid(16) flags(4) attrs(4) times(24) size(4) icon(4) ...
pos = 0x4C
if flags & HAS_IDLIST:
    pos += 2 + int.from_bytes(blob[pos:pos+2], "little")
# then, in order: NAME, RELATIVE_PATH, WORKING_DIR, ARGUMENTS, ICON
# each one is: u16 count, then count*2 bytes of UTF-16LE
```

**Key observation:** the payload is entirely in ARGUMENTS. The rest of the
fields exist to make it look plausible in Explorer.

## Vulnerability Analysis

### Finding the Bug

There is no exploit — there is a **delivery technique**. The shortcut abuses a
trusted binary so no malicious file needs to be dropped:

| Layer | What it is | Why it works |
|-------|-----------|--------------|
| 1 | `.lnk` to `powershell.exe` | targets a signed Microsoft binary (LOLBin) |
| 2 | `-Enc` argument | PowerShell's documented encoded-command flag |
| 3 | UTF-16LE + base64 | looks like noise to a grep-based filter |
| 4 | reversed hex blob | defeats naive string matching |
| 5 | XOR with an inline key | defeats "just decode everything" |

**Root cause:** `CWE-1023`/LOLBin abuse — the malicious component is a *command
line*, not a file, so file-based allowlisting misses it.

---

## Exploitation

### Step 1: Get the arguments

```bash
$ strings -el Quarterly_Report_2024.lnk | grep -- -Enc
-NoP -W Hidden -Enc JABrAD0AJwBwAGgAaQBzAGgAMgAwADIANAAnAAoAIwAgAGI...
```

### Step 2: Decode `-Enc`

PowerShell expects **base64 of UTF-16LE script text**. Two ways:

```bash
$ echo 'JABrAD0A...' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

```python
import base64
print(base64.b64decode(enc).decode("utf-16-le"))
```

```
$k='phish2024'
# blob is stored backwards to defeat naive string matching
$b='d465b570d5b03014452520b57163601400a535d630d15031911514e57...'
$h=-join $b[($b.Length-1)..0]
```

The trailing NUL bytes in a naive `base64 -d` are the giveaway that the text is
UTF-16: each ASCII character is followed by `\x00`.

### Step 3: Undo the layers in reverse order

The script stores the blob **reversed**, then hex-encoded, then XOR'd. So:
reverse the *hex string*, hex-decode, then XOR.

```python
raw = bytes.fromhex(blob_hex[::-1])          # un-reverse the string, then hex
key = b"phish2024"
plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).decode()
```

### Getting the Flag

```
PWNED::flag{y0u_f0und_th3_wr0ng_l4y3r}::sensei{lnk_ch41n_d30bfusc4t3d}
```

Careful: there is a decoy. `flag{...}` is **not** a valid submission — the
event uses `sensei{...}`. The decoy is there to make grepping-and-stopping feel
wrong.

**Output:**

```
[+] flag : sensei{lnk_ch41n_d30bfusc4t3d}
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""Challenge 04 - phish_bait."""
import argparse, base64, re, struct, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
args = ap.parse_args()

blob = urllib.request.urlopen(
    "http://%s:%d/Quarterly_Report_2024.lnk"
    % (args.host, args.port)).read()

flags = struct.unpack_from("<I", blob, 20)[0]
pos = 0x4C
if flags & 1:                                    # HAS_IDLIST
    pos += 2 + struct.unpack_from("<H", blob, pos)[0]

fields = {}
for bit, name in ((4, "name"), (8, "rel"), (16, "wd"), (32, "args"), (64, "icon")):
    if not flags & bit:
        continue
    n = struct.unpack_from("<H", blob, pos)[0]
    pos += 2
    fields[name] = blob[pos:pos + n * 2].decode("utf-16-le")
    pos += n * 2

enc = re.search(r"-enc\s+(\S+)", fields["args"], re.I).group(1)
script = base64.b64decode(enc).decode("utf-16-le")

blob_hex = re.search(r"\$b='([0-9a-f]+)'", script).group(1)
key = re.search(r"\$k='([^']+)'", script).group(1).encode()
plain = bytes(b ^ key[i % len(key)]
              for i, b in enumerate(bytes.fromhex(blob_hex[::-1]))).decode()

print(plain)
print(re.search(r"sensei\{[^}]+\}", plain).group(0))
```

---

## Mitigation / Lessons Learned

- **CWE-1023** (incomplete comparison / allowlisting) and LOLBin abuse
- **Detection:** shortcuts whose target is a scripting host and whose arguments
  contain `-enc`, `-nop`, `-w hidden` are high-signal. So is a `.lnk` over a few
  hundred bytes with a giant argument field.
- **Defender takeaway:** log and inspect the *command line*, not just the file
  hash. `-Enc` is a documented flag, so detection must look at the decoded
  content.

## References

- [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/) — shortcut format
- [about_PowerShell.exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe) — `-EncodedCommand` is base64 UTF-16LE
- [LOLBAS](https://lolbas-project.github.io/) — living-off-the-land binaries

---

> *"Nothing malicious was downloaded. That is what made it work."*
>
> — `@enc0der` | CYBERSENSEI-EH
