# First Peek

| Field          | Details                                    |
|----------------|--------------------------------------------|
| **Group**      | `CYBERSENSEI-EH`                           |
| **Category**   | `Misc` (malware analysis, static)          |
| **Difficulty** | `Easy`                                     |
| **Points**     | `100 pts`                                  |
| **Author**     | `@enc0der`                          |
| **Flag**       | `sensei{0v3rl4y_h1d1ng_1n_pl41n_s1ght}`                         |

---

## Synopsis

You are handed a quarantined Windows executable and a triage ticket. The flag
is not in one place: one half sits inside a PE data section, the other half is
in an **overlay** appended after the last section. Both halves are base64
encoded, so `grep sensei` finds nothing.

Nothing needs to be executed.

## Skills Required

- What a PE file is (`MZ` header, sections, offsets)
- `strings`, `file`, `xxd`
- Recognising base64

## Skills Learned

- How to tell where the last PE section ends and the overlay begins
- Why `strings` output is a starting point, not a conclusion
- Splitting and reassembling encoded data

## Environment Setup

```bash
# you are given these two files:
#   invoice_viewer.exe
#   README_TRIAGE.txt
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `file` | confirm PE32+ |
| `strings` | first pass at readable data |
| `xxd` | inspect the end of the file |
| `python3` | parse the section table / decode |

---

## Enumeration

### Initial Reconnaissance

```
$ file invoice_viewer.exe
invoice_viewer.exe: PE32+ executable (console) x86-64, for MS Windows
```

```
$ strings -a invoice_viewer.exe | head -20
invoice-migration
sync=1
c2Vuc2VpeyB2M3JsNHlfaDFk...
```

Nothing is labelled. Two base64 runs stand out because they are the only
long, high-entropy, printable-looking blobs in the file.

There is a `README_TRIAGE.txt` in the bundle:

```
TICKET: SOC-2024-0311
HOST  : WIN-FIN-014
```

### Analysing the File

```
$ python3 - <<'EOF'
import struct
b = open("invoice_viewer.exe","rb").read()
e = struct.unpack_from("<I", b, 0x3C)[0]
n = struct.unpack_from("<H", b, e+6)[0]
opt = struct.unpack_from("<H", b, e+20)[0]
base = e + 24 + opt
end = 0
for i in range(n):
    off = base + i*40
    name = b[off:off+8].rstrip(b"\x00").decode()
    rsize, rptr = struct.unpack_from("<II", b, off+16)
    print(f"{name:8s} raw=0x{rptr:06x} size={rsize}")
    end = max(end, rptr+rsize)
print("last section ends at 0x%x, file is 0x%x bytes" % (end, len(b)))
EOF
```

```
.text    raw=0x000400 size=6656
.data    raw=0x002000 size=8448
...
last section ends at 0x5c00, file is 0x5c49 bytes
```

73 bytes live past the last section: that is the overlay.

## Vulnerability Analysis

### Finding the Bug

There is no vulnerability — there is an **analysis gap**. The Windows loader
only maps bytes covered by section headers. Anything after the last section is
ignored at load time, which is exactly why packers and droppers stuff config
there.

```python
# annotated: where the two halves live
# .data section  -> first base64 run
# overlay        -> second base64 run
```

**Root cause:** data placed outside the mapped image is not surfaced by tools
that only walk sections.

---

## Exploitation

### Step 1: Recover the first half

```python
import re, base64
blob = open("invoice_viewer.exe","rb").read()
a = re.search(rb"[A-Za-z0-9+/=]{12,}", blob)
print(base64.b64decode(a.group(0)).decode())
```

```
sensei{0v3rl4y_
```

### Step 2: Recover the second half

```bash
$ xxd invoice_viewer.exe | tail -3
00005c00: 0d0a 4d57 356e 587a 4675 5833 4273 4e44 1ng_1n_pl4nND
00005c10: 466e 5833 4d78 5a32 6830 6651 3d3d 0d0a  FnX3MxZ2g0fQ==..
```

```python
b = [m.group(0) for m in re.finditer(rb"[A-Za-z0-9+/=]{12,}", blob)][-1]
print(base64.b64decode(b).decode())
```

```
h1d1ng_1n_pl41n_s1ght}
```

### Getting the Flag

```python
flag = part_a + part_b
print(flag)
```

**Output:**

```
[+] flag : sensei{0v3rl4y_h1d1ng_1n_pl41n_s1ght}
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""Challenge 01 - first_peek."""
import argparse, base64, re, struct, urllib.request

def overlay_offset(blob):
    e = struct.unpack_from("<I", blob, 0x3C)[0]
    n = struct.unpack_from("<H", blob, e + 6)[0]
    opt = struct.unpack_from("<H", blob, e + 20)[0]
    sect = e + 24 + opt
    end = 0
    for i in range(n):
        rsize, rptr = struct.unpack_from("<II", blob, sect + i * 40 + 16)
        end = max(end, rptr + rsize)
    return end

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
args = ap.parse_args()

blob = urllib.request.urlopen(
    "http://%s:%d/invoice_viewer.exe" % (args.host, args.port)).read()
print("overlay at 0x%x" % overlay_offset(blob))

runs = [m.group(0) for m in re.finditer(rb"[A-Za-z0-9+/=]{12,}", blob)]
halves = []
for r in runs:
    try:
        d = base64.b64decode(r)
    except Exception:
        continue
    if all(32 <= c < 127 for c in d):
        halves.append(d.decode())
print("".join(halves))
```

---

## Mitigation / Lessons Learned

- **CWE-693**: Protection Mechanism Failure (in tooling, not the sample)
- **Fix:** parse the whole file, not just mapped sections. Compare "end of last
  section" with file size on every PE you triage.
- **Decoys are cheap.** A grep that returns a flag-shaped string is a reason to
  check the *format* and the *provenance*, not a reason to submit.

## References

- [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format): section table and overlay layout

---

> *"The loader ignores it. That is exactly why it is there."*
>
> — `@enc0der` | CYBERSENSEI-EH
