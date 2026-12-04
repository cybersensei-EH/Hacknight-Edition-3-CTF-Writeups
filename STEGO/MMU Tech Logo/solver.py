#!/usr/bin/env python3
"""
Challenge : MMU Tech Logo
Event     : CYBERSENSEI-EH Hacknight
Category  : Stego
Author    : @kanyoko

Solves the logo_stego.png chain:
  1. Bit-plane fragments ? ZIP password + PDF password
  2. Carve appended ZIP after PNG IEND
  3. Unlock ZIP (scarmkadinali)
  4. Unlock PDF (4x9117_papajones)
  5. Extract the sensei{...} flag
"""

from __future__ import annotations

import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

FRAGMENTS = {
    "R1": "4x9117_",
    "G0": "scarmkadinali",  # ZIP password
    "B2": "papajones",
}

ZIP_PASSWORD = FRAGMENTS["G0"]
PDF_PASSWORD = FRAGMENTS["R1"] + FRAGMENTS["B2"]  # 4x9117_papajones

FLAG_RE = re.compile(rb"sensei\{[A-Za-z0-9_]+\}")


def find_zip_offset(data: bytes) -> int:
    """Return offset of the first ZIP local-file header after PNG IEND."""
    iend = data.find(b"IEND")
    if iend == -1:
        raise ValueError("Not a valid PNG (missing IEND)")
    after_png = iend + 8
    idx = data.find(b"PK\x03\x04", after_png)
    if idx == -1:
        raise ValueError("No ZIP local header found after PNG IEND")
    return idx


def unlock_pdf(locked: Path, unlocked: Path, password: str) -> None:
    result = subprocess.run(
        [
            "qpdf",
            f"--password={password}",
            "--decrypt",
            str(locked),
            str(unlocked),
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"qpdf failed: {result.stderr.strip() or result.stdout}")


def pdf_text(pdf_path: Path) -> str:
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(pdf_path))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    except Exception:
        result = subprocess.run(
            ["pdftotext", str(pdf_path), "-"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError("Could not extract PDF text (need pypdf or pdftotext)")
        return result.stdout


def pick_flag(pdf_path: Path) -> str:
    text = pdf_text(pdf_path)

    labelled = re.search(
        r"this is the flag:\s*(sensei\{[A-Za-z0-9_]+\})",
        text,
        flags=re.IGNORECASE,
    )
    if labelled:
        return labelled.group(1)

    matches = re.findall(r"sensei\{[A-Za-z0-9_]+\}", text)
    if not matches:
        matches_b = FLAG_RE.findall(pdf_path.read_bytes())
        if not matches_b:
            raise RuntimeError("No sensei{...} flag found in unlocked PDF")
        return matches_b[0].decode()
    return matches[0]


def solve(png_path: Path) -> str:
    data = png_path.read_bytes()
    print(f"[+] Carrier : {png_path} ({len(data)} bytes)")
    print(
        f"[+] Bit-plane fragments: "
        f"{FRAGMENTS['R1']} | {FRAGMENTS['G0']} | {FRAGMENTS['B2']}"
    )
    print(f"[+] ZIP password : {ZIP_PASSWORD}")
    print(f"[+] PDF password : {PDF_PASSWORD}")

    zip_off = find_zip_offset(data)
    print(f"[+] ZIP header at offset {zip_off}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        zip_path = tmp_path / "payload.zip"
        zip_path.write_bytes(data[zip_off:])

        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            info = zf.getinfo(names[0])
            encrypted = bool(info.flag_bits & 0x1)
            print(f"[+] ZIP contains: {names} (encrypted={encrypted})")
            zf.extractall(tmp_path, pwd=ZIP_PASSWORD.encode())
            locked = tmp_path / names[0]

        unlocked = tmp_path / "unlocked.pdf"
        unlock_pdf(locked, unlocked, PDF_PASSWORD)
        flag = pick_flag(unlocked)

    if data[:8] != b"\x89PNG\r\n\x1a\n":
        print("[!] Warning: missing PNG signature")
    else:
        w, h = struct.unpack(">II", data[16:24])
        print(f"[+] PNG still valid: {w}x{h}")

    return flag


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} logo_stego.png", file=sys.stderr)
        sys.exit(1)

    flag = solve(Path(sys.argv[1]))
    print(f"[+] Flag: {flag}")


if __name__ == "__main__":
    main()
