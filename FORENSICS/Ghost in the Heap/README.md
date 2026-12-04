# Ghost in the Heap

| Field | Details |
|---|---|
| **Category** | Forensics — Memory Forensics |
| **Difficulty** | Medium |
| **Points** | 250 |
| **Author** | @Mua254 |
| **Flag** | sensei{REDACTED} |

## Synopsis

The artifact is an ELF core dump from a cache-worker process. Its heap contains multiple cache slots, including stale decoys and one active entry. The active entry holds an XOR-encrypted global flag and the matching key. Identify the active record, pair its key and hex blob, and decode the flag.

## Skills Required

- Basic Linux command-line use.
- Familiarity with file identification, ELF notes, and printable strings.
- Basic Python and bytewise XOR.

## Skills Learned

- Distinguishing a process core dump from a disk image or ordinary executable.
- Using ELF notes and strings to triage a memory artifact.
- Recognizing that stale memory records can be decoys.
- Recovering a sensitive value from an active heap cache entry.

## Tools Used

| Tool | Purpose |
|---|---|
| `file` | Identify the artifact as an ELF core dump |
| `readelf -n` | Inspect process notes and identify the captured process |
| `strings -a -t x` | Locate cache-slot labels and printable heap data |
| `Python 3` | XOR the active blob and validate the flag |
| `gdb` / `gcore` | Optional inspection and organizer-side core generation |

## Enumeration

### Initial Reconnaissance

Start with file identification and ELF notes:

```bash
file memory.core
readelf -n memory.core
```

The file is a Linux ELF core captured from `cache-agent`. It is a process-memory snapshot, not a complete physical-memory image. The generator captures only the purpose-built challenge process.

### Search the Memory Strings

List printable strings with their file offsets:

```bash
strings -a -t x memory.core | grep -E 'MEMORY SNAPSHOT|CACHE_SLOT|ACTIVE_CACHE|STALE_CACHE|operator reminder'
```

The cache contains a stale slot and an active slot. The active record has the label `CACHE_SLOT_02_STATE=ACTIVE` and states that its key belongs to that slot. Ignore `STALE_CACHE_KEY` and `STALE_CACHE_BLOB_HEX`; they are decoys.

Some strings may be format templates from the mapped program text, such as `ACTIVE_CACHE_KEY=%s` or an empty `ACTIVE_CACHE_BLOB_HEX=` prefix. Use the populated heap values—the key has characters after `=`, and the blob has a long hexadecimal value. Their offsets may vary between captures.

## Memory Analysis and Flag Recovery

The active record exposes two values in the captured heap:

```text
ACTIVE_CACHE_KEY=<random XOR key>
ACTIVE_CACHE_BLOB_HEX=<hex bytes>
```

Each blob byte was produced by XORing one plaintext flag byte with the repeating key byte at the same position. Recover the plaintext with:

```python
from pathlib import Path
import re

core = Path("memory.core").read_bytes()
key = re.search(rb"ACTIVE_CACHE_KEY=([a-z0-9]{8,80})", core).group(1)
blob_hex = re.search(rb"ACTIVE_CACHE_BLOB_HEX=([0-9a-f]{16,320})", core).group(1)
blob = bytes.fromhex(blob_hex.decode("ascii"))
flag = bytes(value ^ key[i % len(key)] for i, value in enumerate(blob))
print(flag.decode("ascii"))
```

The shared global flag is:

```text
sensei{h34p_sleuth_m3m0ry}
```

Every participant uses the same flag. Keep the answer in this maintainer-only writeup until organizers allow publication.

## Full Solver

The maintainer solver automates the active-record extraction and XOR step:

```bash
python3 solver/solve.py memory.core
```

## Dead Ends and Lessons

- The ELF core is not a complete system RAM image, so full-system process-list plugins are not needed for this challenge.
- The stale cache slot is intentionally present. Pair the key and blob from the active slot rather than combining fields from different records.
- `strings` is useful for triage, but memory contents should be interpreted in context. A printable value may be a stale record, a format string, or a clue rather than the target data.
- Sensitive values can remain recoverable from process memory after an application believes it has finished using them. Minimize secret lifetime and clear temporary buffers where practical.

## References

- `man 5 core` — Linux ELF core-dump format and notes.
- `man gcore` — creating a core file from a running process.
- `man strings` — extracting printable strings from binary files.

---

> “The process exited. Its secrets did not.”
>
> — `@MUA254` | CYBERSENSEI-EH
