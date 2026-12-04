# Hidden in the PDF

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Group**          | `CYBERSENSEI-EH`                     |
| **Category**       | `Forensics`                          |
| **Difficulty**     | `Easy`                               |
| **Points**         | `150 pts`                            |
| **Author**         | `steve`                              |
| **Flag**           | `sensei{REDACTED}`                   |

---

## Synopsis

Safitech's 2026 company profile looks like an ordinary two-page PDF. A grey "Internal ref" line on page 2 looks like the flag, but it's a decoy. The real flag is drawn in white 6 pt text on the white page. It's invisible on screen, but it's still a normal text object, so selecting or extracting the text reveals it.

---

## Skills Required

- Opening a PDF and using a viewer's select-all
- Basic Linux command line (`grep`, pipes)

## Skills Learned

- Text that is hidden by colour, size or a covering shape is still in the file
- Extracting PDF text with `pdftotext` and Python instead of trusting the rendered page
- Spotting a decoy flag and checking a flag before submitting it

---

## Environment Setup

No instance is needed. The only file is `Safitech_Company_Profile_2026.pdf`.

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `exiftool` / `pdfinfo` | Read document metadata |
| `pdftotext` (poppler-utils) | Extract every text object, visible or not |
| `PDF viewer` | Select-all to highlight invisible text |

---

## Enumeration

### Initial Reconnaissance

We're given one file:

```bash
$ file Safitech_Company_Profile_2026.pdf
Safitech_Company_Profile_2026.pdf: PDF document, version 1.4, 2 page(s)
```

Opening it shows a normal company profile. Page 1 has services (custom software, point of sale, manufacturing systems, IT consulting). Page 2 has the team (Stephen Mulei, Kelvin Mitau, Reuben Wahome, Amani Otieno) and contact details.

### Analyzing Source / Challenge Files

**Dead end 1: the metadata.** `exiftool` shows only ordinary branding:

```
Title    : Safitech Solutions - Company Profile 2026
Author   : Safitech Solutions
Creator  : Safitech Marketing
Subject  : Company profile
Keywords : ICT, software, POS, Kenya
```

**Dead end 2: the decoy.** Near the bottom of page 2 there is a small grey line:

```
Internal ref: sensei{n0t_th1s_0n3_l00k_cl0s3r}
```

It matches the flag format, but the text itself tells you to look closer, and the scoreboard rejects it.

**Key observations so far:**

1. Nothing on screen except the decoy looks like a flag
2. Page 2 has a lot of empty white space below the contact section
3. A "look closer" hint suggests something is on the page but not visible

---

## Vulnerability Analysis

### Finding the Bug

The flag was "hidden" by giving it the same colour as the background. In the page's content stream it is an ordinary text-show operation, just with a white fill colour (`1 1 1 rg`) and a 6 pt font. Colour only affects how the text is drawn. Text extraction, search, select-all and screen readers ignore colour, so they all see it.

**Root cause:** Content hidden visually (white on white) instead of being removed from the document before it was published.

---

## Exploitation

### Step 1: Select all on page 2

Open page 2 in any PDF viewer and press **Ctrl+A**. The selection highlight shows a short line of text in the empty space below the contact section, where nothing seemed to be. Copying and pasting it anywhere reveals the text.

### Step 2: Extract all text from the command line

`pdftotext` writes every text object to stdout, regardless of colour:

```bash
$ pdftotext Safitech_Company_Profile_2026.pdf - | grep sensei
Internal ref: sensei{n0t_th1s_0n3_l00k_cl0s3r}
sensei{wh1t3_0n_wh1t3_1s_n0t_h1dd3n}
```

Two results come back. The first is the visible grey decoy, so the second, which nobody could see on the page, is the real flag. The flag text itself confirms it: *white on white is not hidden*.

### Getting the Flag

```bash
$ python3 solve.py
[*] Found: sensei{n0t_th1s_0n3_l00k_cl0s3r}
[*] Found: sensei{wh1t3_0n_wh1t3_1s_n0t_h1dd3n}
[+] Flag: sensei{wh1t3_0n_wh1t3_1s_n0t_h1dd3n}
```

**Output:**

```
sensei{wh1t3_0n_wh1t3_1s_n0t_h1dd3n}
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""
Challenge : Hidden in the PDF
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : Forensics
Author    : @steve

Extracts every text object from the PDF (visible or not) and prints the
strings that match the flag format. Needs `pdftotext` (poppler-utils).

Usage: python3 solve.py [path/to/Safitech_Company_Profile_2026.pdf]
"""

import re
import subprocess
import sys

PDF = sys.argv[1] if len(sys.argv) > 1 else "../dist/Safitech_Company_Profile_2026.pdf"
FLAG_RE = re.compile(r"sensei\{[^}]+\}")


def solve():
    # pdftotext ignores colour, so white-on-white text comes out like any other text.
    text = subprocess.run(["pdftotext", PDF, "-"], capture_output=True, text=True, check=True).stdout

    candidates = FLAG_RE.findall(text)
    for c in candidates:
        print(f"[*] Found: {c}")

    # The visible grey 'Internal ref' line is a decoy that tells you to look closer.
    real = [c for c in candidates if "l00k_cl0s3r" not in c]
    print(f"[+] Flag: {real[0]}")


if __name__ == "__main__":
    solve()
```

Pure-Python alternative with `pypdf` (`pip install pypdf`):

```python
from pypdf import PdfReader
for page in PdfReader("Safitech_Company_Profile_2026.pdf").pages:
    for line in page.extract_text().splitlines():
        if "sensei{" in line:
            print(line)
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-212 — Improper Removal of Sensitive Information Before Storage or Transfer`
- **Fix:** Delete sensitive text before exporting, or use a real redaction tool (for example Acrobat's *Redact*) that removes the underlying text. Then check the export with `pdftotext`.
- **Takeaways:**
  - Hiding is not removing. White text, tiny fonts and black boxes drawn over text only hide content from the eye.
  - Extract before you read. `pdftotext` on any document under investigation takes seconds and shows everything.
  - Check a flag before you submit it. A string that is easy to see and matches the format is suspicious.
  - Real-world link: badly redacted PDFs have leaked names and figures from court filings and government reports, because black boxes were drawn over text that was still there underneath.

---

## References

- [pdftotext man page](https://www.xpdfreader.com/pdftotext-man.html): text extraction options
- [CWE-212](https://cwe.mitre.org/data/definitions/212.html): improper removal of sensitive information
- [Sanitization (Wikipedia)](https://en.wikipedia.org/wiki/Sanitization_(classified_information)): real cases of failed PDF redaction

---

> *"If you can copy it, you didn't hide it."*
>
>       steve | CYBERSENSEI-EH
