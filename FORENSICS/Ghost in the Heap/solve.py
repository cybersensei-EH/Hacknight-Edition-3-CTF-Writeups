#!/usr/bin/env python3
"""Recover the shared global flag from the Ghost in the Heap ELF core artifact."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

KEY_RE = re.compile(rb"ACTIVE_CACHE_KEY=([a-z0-9]{8,80})")
BLOB_RE = re.compile(rb"ACTIVE_CACHE_BLOB_HEX=([0-9a-f]{16,320})")
FLAG_RE = re.compile(r"^sensei\{[a-z0-9_@-]+\}$")


class SolveError(RuntimeError):
    pass


def solve(core_path: Path) -> str:
    if not core_path.is_file():
        raise SolveError(f"Core file not found: {core_path}")
    data = core_path.read_bytes()
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise SolveError("Input is not an ELF memory artifact")
    # e_type is the 16-bit field at byte offset 16; ET_CORE == 4.
    byte_order = "little" if data[5] == 1 else "big" if data[5] == 2 else None
    if byte_order is None or int.from_bytes(data[16:18], byte_order) != 4:
        raise SolveError("Input is an ELF file, but not an ELF core dump")

    keys = KEY_RE.findall(data)
    blobs = BLOB_RE.findall(data)
    if len(keys) != 1 or len(blobs) != 1:
        raise SolveError(
            f"Expected exactly one active cache key and blob; found {len(keys)} key(s), {len(blobs)} blob(s)"
        )
    key = keys[0]
    encrypted = bytes.fromhex(blobs[0].decode("ascii"))
    plaintext = bytes(value ^ key[index % len(key)] for index, value in enumerate(encrypted))
    try:
        flag = plaintext.decode("ascii")
    except UnicodeDecodeError as error:
        raise SolveError("Recovered cache entry is not ASCII text") from error
    if not FLAG_RE.fullmatch(flag):
        raise SolveError("Recovered data does not match the sensei{...} global flag format")
    return flag


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("memory_core", type=Path, help="Shared global memory.core file")
    args = parser.parse_args()
    try:
        print(f"[+] Flag: {solve(args.memory_core.resolve())}")
    except (OSError, SolveError) as error:
        print(f"[-] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
