# The Quiet C2

| Field          | Details                                    |
|----------------|--------------------------------------------|
| **Group**      | `CYBERSENSEI-EH`                           |
| **Category**   | `Misc` (malware analysis, static)          |
| **Difficulty** | `Medium`                                   |
| **Points**     | `250 pts`                                  |
| **Author**     | `@enc0der`                                 |
| **Flag**       | `sensei{rc4_c0nf1g_w4s_th3_34sy_p4rt}`                         |

---

## Synopsis

EDR killed the implant before it could beacon, but the binary was copied
intact. Its configuration block is encrypted at rest with RC4, and the key is
still sitting in `.rdata` next to the key-scheduling routine.

Extract the config, find the C2 infrastructure, grab the flag.

## Skills Required

- Reading disassembly or spotting crypto constants
- Basic Python
- The idea of a stream cipher

## Skills Learned

- Recognising RC4 from its KSA/PRGA structure
- Extracting an embedded symmetric key
- Structured config extraction from a sample

## Environment Setup

```bash
# you are given these two files:
#   svchost_sync.exe
#   README_CASE.txt
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `strings` | locate the key and the blob marker |
| `objdump -d` / Ghidra | confirm the RC4 routine |
| `python3` | implement RC4 (20 lines) |

---

## Enumeration

### Initial Reconnaissance

```
$ file svchost_sync.exe
svchost_sync.exe: PE32+ executable (console) x86-64, for MS Windows
```

```
$ strings -a svchost_sync.exe | grep -Ei 'migr|[0-9a-f]{60}'
2a075cf817d770cb82342a40cc6f8fd3d00cea1ec0dd86d1ddfba42f...
migr4t10n-2024
```

Two useful things immediately:

1. One very long hex run — far longer than any normal string, and clearly not
   plaintext. That is a keyed blob.
2. One ASCII string that has the shape of a key: `migr4t10n-2024`.

### Analysing the Sample

Check whether the string is really a key by looking for the routine that uses
it:

```bash
$ objdump -d svchost_sync.exe | grep -A6 'mov.*0x100'
```

The pattern to look for is RC4's key scheduling:

```
i = 0..255         -> S[i] = i
j = (j + S[i] + key[i % keylen]) & 0xFF
swap(S[i], S[j])
```

The template expresses exactly that, and the S-box is a 256-byte `.bss`
buffer:

```c
static void rc4_init(unsigned char *S, const unsigned char *key, unsigned len) {
    for (i = 0; i < 256; i++) S[i] = i;
    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % len]) & 0xFF;
        swap(S[i], S[j]);
    }
}
```

**Key observations:**

1. 256-entry loop with `& 0xFF` → stream cipher with a byte-permutation state.
2. The key is passed as a pointer to the ASCII literal above.
3. The ciphertext is that hex blob, encoded so it survives tooling.

## Vulnerability Analysis

### Finding the Bug

The configuration is encrypted with RC4 using a key that is hardcoded in the
same binary. That is not protection: it is a speed bump.

```c
/* annotated */
static const char g_cfg_key[] = "migr4t10n-2024";   /* key ships with data */
rc4_init(g_sbox, (const unsigned char *)g_cfg_key, sizeof(g_cfg_key) - 1);
```

**Root cause:** `CWE-321: Use of a Hard-coded Cryptographic Key`.

---

## Exploitation

### Step 1: Pull out the blob and the key

```python
import re
blob = open("svchost_sync.exe", "rb").read()
run    = max(re.findall(rb"[0-9a-f]{100,}", blob), key=len)
cipher = bytes.fromhex(run.decode())
key    = re.search(rb"(migr4t10n-20\d\d)", blob).group(1)
print(len(cipher), key)
```

```
306 b'migr4t10n-2024'
```

### Step 2: RC4 is symmetric

```python
def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

print(rc4(key, cipher).decode())
```

### Getting the Flag

```
campaign   = horizon-migration
implant    = beacon/rs-2
sleep      = 300s
jitter     = 35%
c2_primary = 185.62.190.14:443
c2_backup  = hxxps://cdn-relay.kestrel-ops[.]net/api/v2
useragent  = Mozilla/5.0 (Windows NT 10.0; Win64; x64) Sync/1.4
tasking_id = OPS-4471
loot_flag  = sensei{...}
```

**Output:**

```
[+] flag : sensei{rc4_c0nf1g_w4s_th3_34sy_p4rt}
```

The C2 indicators are the real deliverable in a SOC context: the flag just proves you got there.

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""Challenge 03 - the_quiet_c2."""
import argparse, re, urllib.request

def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) & 0xFF; j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8080)
args = ap.parse_args()

blob = urllib.request.urlopen(
    "http://%s:%d/svchost_sync.exe" % (args.host, args.port)).read()
run = max(re.findall(rb"[0-9a-f]{100,}", blob), key=len)
cipher = bytes.fromhex(run.decode())
key = re.search(rb"(migr4t10n-20\d\d)", blob).group(1)
cfg = rc4(key, cipher).decode()
print(cfg)
print([l for l in cfg.splitlines() if "loot_flag" in l][0].split("=")[1].strip())
```

---

## Mitigation / Lessons Learned

- **CWE-321** — hardcoded key; **CWE-327** — RC4 is cryptographically broken
  (`RFC 7465` forbids it in TLS).
- **Detection:** RC4 constants (`0x100`, `0xFF`, 256-byte state) in a binary
  plus a long high-entropy blob is a strong config-extraction signal.
- **Defender takeaway:** treat every embedded key as public. Real implants
  derive keys from campaign material or use asymmetric crypto for configs.

## References

- [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465) — prohibiting RC4
- [MITRE ATT&CK T1027](https://attack.mitre.org/techniques/T1027/) — obfuscated files or information

---

> *"A hardcoded key is a comment that says: here is the key."*
>
> — `@enc0der` | CYBERSENSEI-EH
