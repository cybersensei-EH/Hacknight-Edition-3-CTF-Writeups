# MMU Tech Logo

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Category**       | `Stego`                              |
| **Difficulty**     | `Medium`                             |
| **Points**         | `200 pts`                            |
| **Author**         | `Mr. Kanyoko`                           |
| **Flag**           | `sensei{REDACTED}`  |

---

## Synopsis

Players receive a single PNG � the MMU Tech Community logo. The image hides three password fragments in RGB bit planes, plus an appended ZIP that holds a locked PDF. One fragment unlocks the ZIP; the other two assemble into the PDF password. Solve via AperiSolve bit planes ? carve ZIP ? unlock ZIP ? unlock PDF ? flag.

---

## Skills Required

- Basic file-type awareness (`file`, PNG vs appended data)
- Comfort with steganography tools (AperiSolve / Stegsolve / `zsteg`)
- Extracting embedded archives (`binwalk`, `foremost`, or manual carving)
- Opening password-protected PDFs

## Skills Learned

- How text can be painted into individual colour bit planes
- Why PNG viewers ignore trailing bytes after `IEND` (polyglot / appended payload)
- Separating decoy fragments from the real password
- End-to-end stego ? crypto ? document chain

---

## Environment Setup

No Docker instance. Local analysis only.

**Tools Used:**

| Tool | Purpose |
|------|---------|
| [AperiSolve](https://www.aperisolve.com/) | Primary intended path � bit planes + binwalk-style findings |
| `binwalk` | Confirm / extract the appended ZIP |
| `unzip` / `qpdf` | Unpack the ZIP and unlock the PDF |
| `file` / `xxd` | Sanity-check the carrier |
| `Stegsolve / zsteg` | Offline bit-plane browsing |

```bash
# Optional local toolkit
sudo apt install binwalk qpdf unzip -y
```

---

## Enumeration

### Initial Reconnaissance

Challenge file:

```
logo_stego.png
```

```bash
$ file logo_stego.png
logo_stego.png: PNG image data, 1268 x 1241, 8-bit/color RGB, non-interlaced

$ ls -la logo_stego.png
-rw-rw-r-- 1 user user 1297080 logo_stego.png
```

Visually the logo looks clean � no obvious watermark or weird colour banding. File size (~1.3 MB) is a bit large for a simple logo, which is a soft hint that extra data may be appended.

### Analyzing Source / Challenge Files

PNG structure ends at the `IEND` chunk. Anything after that is invisible to normal image viewers but recoverable with forensics tools.

```bash
$ binwalk logo_stego.png

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             PNG image, 1268 x 1241, 8-bit/color RGB...
41            0x29            Zlib compressed data, default compression
1001333       0xF4775         Zip archive data, encrypted ... name: MMU_Tech_Community_locked.pdf
```

> **Why the extra files after `binwalk -e`?**  
> Binwalk carves *everything* it recognises � including zlib streams that belong to the PNG�s own `IDAT` chunks (`29`, `29.zlib`). Those are not part of the challenge payload. The real find is the encrypted ZIP (`F4775.zip`). If extraction also drops a PDF beside it, that means the ZIP was opened without a password (or wasn�t encrypted yet). With encryption enabled, you get the ZIP first and must unlock it.

**Key observations so far:**

1. The image is a valid RGB PNG that still opens normally.
2. An **encrypted** ZIP starts at offset `1001333` and contains a locked PDF.
3. Bit-plane fragments supply both the ZIP password and the PDF password.

---

## Vulnerability Analysis

### Finding the Bug

Two intentional hiding techniques are stacked:

1. **Bit-plane steganography** � readable text is painted into specific RGB bit planes so AperiSolve�s bit-plane view reveals password fragments.
2. **Appended polyglot payload** � a ZIP (holding an encrypted PDF) is concatenated after the PNG `IEND` chunk.

| Fragment | Channel | Bit plane | Role |
|----------|---------|-----------|------|
| `4x9117_` | Red | 1 | PDF password part 1 |
| `scarmkadinali` | Green | 0 (LSB) | ZIP password |
| `papajones` | Blue | 2 | PDF password part 2 |

**Root cause:** Secrets are hidden in low bit planes and trailing file bytes � not encrypted at the image layer. Anyone who inspects planes and carves the trailer can recover the chain.

---

## Exploitation

### Step 1: Inspect bit planes with AperiSolve

Upload `logo_stego.png` to [AperiSolve](https://www.aperisolve.com/) and open **Bit planes**.

Walk the RGB planes until text appears:

- **R1** ? `4x9117_`

  ![R1 bit plane showing 4x9117_](assets/R1_4x9117_.png)

- **G0** ? `scarmkadinali`

  ![G0 bit plane showing scarmkadinali](assets/G0_scarmkadinali.png)

- **B2** ? `papajones`

  ![B2 bit plane showing papajones](assets/B2_papajones.png)

Offline equivalent (Stegsolve / custom script): extract `((channel >> bit) & 1) * 255` for each plane.

### Step 2: Map fragments to the two locks

All three strings are used:

| Secret | Unlocks |
|--------|---------|
| `scarmkadinali` | the appended ZIP |
| `4x9117_` + `papajones` ? `4x9117_papajones` | the PDF inside |

### Step 3: Carve and unlock the ZIP

```bash
$ binwalk -e logo_stego.png
$ cd _logo_stego.png.extracted
# Ignore 29 / 29.zlib (PNG IDAT noise). Focus on the encrypted ZIP:
$ unzip -P 'scarmkadinali' F4775.zip
Archive:  F4775.zip
  inflating: MMU_Tech_Community_locked.pdf
```

![binwalk -e carving the encrypted ZIP, then unzip with password](assets/binwalk_extract_zip.png)

Manual carve if you prefer:

```bash
$ dd if=logo_stego.png of=payload.zip bs=1 skip=1001333
$ unzip -P 'scarmkadinali' payload.zip
```

### Getting the Flag

Unlock the PDF and read page 1:

```bash
$ qpdf --password='4x9117_papajones' --decrypt \
    MMU_Tech_Community_locked.pdf unlocked.pdf

$ pdftotext unlocked.pdf -
```

Near the top of page 1:

```
All agents assemble; this is the flag: sensei{y0u_kn0w_this_s0_MUCH_KUDOS}
```

**Note:** Page 2 also contains `sensei{eiiy_y0u_ar3_mak1ng_b0ssy_mov3s}` buried in body text. That is a **decoy**. The labelled line on page 1 is the real flag.

**Output:**

```
[+] ZIP password : scarmkadinali
[+] PDF password : 4x9117_papajones
[+] Extracted    : MMU_Tech_Community_locked.pdf
[+] Flag         : sensei{y0u_kn0w_this_s0_MUCH_KUDOS}
```
---

## Full Solver Script

See [`solver.py`](solver.py).

```bash
$ python3 solver.py logo_stego.png
[+] Bit-plane fragments: 4x9117_ | scarmkadinali | papajones
[+] ZIP password : scarmkadinali
[+] PDF password : 4x9117_papajones
[+] Flag: sensei{y0u_kn0w_this_s0_MUCH_KUDOS}
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-312 � Cleartext Storage of Sensitive Information` (password fragments in predictable image planes) combined with appended covert channels
- **Fix (defenders):** Don�t hide credentials in media bit planes. Use real encryption with out-of-band key distribution. Strip trailing data from images before publishing (`pngcrush`, re-export, or verify with `binwalk`)
- **Player takeaway:** In stego, check planes *and* the file trailer � AperiSolve covers both

---

## References

- [AperiSolve](https://www.aperisolve.com/) � all-in-one image stego / forensics
- [binwalk](https://github.com/ReFirmLabs/binwalk) � carve embedded archives
- [qpdf](https://qpdf.sourceforge.io/) � encrypt / decrypt PDFs from the CLI
- [PNG specification � IEND](https://www.w3.org/TR/PNG/#11IEND) � why trailing bytes are ignored by viewers

---

> *"If the logo still looks clean, you haven't looked at enough planes."*
>
> Mr. Kanyoko` | CYBERSENSEI-EH
