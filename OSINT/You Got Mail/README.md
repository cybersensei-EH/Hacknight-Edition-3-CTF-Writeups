# You Got Mail

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Category**       | `OSINT`                              |
| **Difficulty**     | `Easy`                               |
| **Points**         | `100 pts`                            |
| **Author**         | `steve`                              |
| **Flag**           | `sensei{REDACTED}`                   |

---

## Synopsis

Amani will send the flag to anyone who asks, but Amani's email address was never published. A Safitech press release lists one staff address, `f.njeri@safitech.co.ke`, which shows the company's address format: *first initial, dot, last name*. Applying that format to Amani's full name gives `a.otieno@safitech.co.ke`. Emailing that address returns the flag.

---

## Skills Required

- Reading HTML source
- Sending an email

## Skills Learned

- Deriving a company's email format from one known address
- Pivoting across sources (a name in one document, a format in another)
- Why predictable addresses make phishing and username guessing easy

---

## Environment Setup

No instance is needed. The file is `yougotmail.html`, and the player needs any email account to send from.

**Tools Used:**

| Tool | Purpose |
|------|---------|
| Browser / text editor | Read the press release |
| Other Safitech challenge files | Find Amani's surname |
| Any email client | Ask Amani for the flag |

---

## Enumeration

### Initial Reconnaissance

`yougotmail.html` is a short press release:

```html
<h1>Safitech opens SafiPOS beta to Nairobi retailers</h1>
<p><i>Nairobi, 24 November 2026</i></p>
...
<h3>Media contact</h3>
<p>Faith Njeri, Communications<br>
   f.njeri@safitech.co.ke</p>
```

There's nothing about Amani in this file. Checking the source for comments or hidden elements turns up nothing either.

### Analyzing Source / Challenge Files

We have one known **name → address** pair:

| Name | Address |
|------|---------|
| Faith Njeri | `f.njeri@safitech.co.ke` |

That gives the format `<first initial>.<lastname>@safitech.co.ke`, all lowercase.

We still need Amani's **surname**. The challenge only says "Amani from the SafiPOS team", but the name appears in other public Safitech material from this event:

| Source | Where | Value |
|--------|-------|-------|
| `Safitech_Company_Profile_2026.pdf` | "Our team", page 2 | Amani Otieno, Junior Developer |
| `lunch_break.jpg` | EXIF `Artist` | Amani Otieno |
| `morning_run.gpx` | `<author><name>` | Amani Otieno |

**Key observations so far:**

1. Safitech builds every address the same way
2. Amani's full name is Amani Otieno

---

## Vulnerability Analysis

### Finding the Bug

The weakness is **predictability**. Once one address and the format behind it are public, every staff member's address can be derived from their name, and names appear on team pages, in metadata and on social media.

```
f.njeri@safitech.co.ke
│ └──── last name
└────── first initial
→ Amani Otieno  ⇒  a.otieno@safitech.co.ke
```

**Root cause:** A predictable email format combined with publicly listed staff names.

---

## Exploitation

### Step 1: Derive the address

```bash
$ python3 solve.py
[*] Known contact : Faith Njeri -> f.njeri@safitech.co.ke
[*] Pattern       : <first initial>.<lastname>@domain
[+] Email Amani Otieno at: a.otieno@safitech.co.ke
[*] Send a polite request for the flag; the reply contains sensei{...}
```

**Dead ends worth knowing:** `amani@`, `amani.otieno@` and `aotieno@` follow other common formats but don't match the one Safitech uses. Always confirm the pattern from a real address instead of guessing.

### Getting the Flag

Send an email to `a.otieno@safitech.co.ke` asking nicely for the flag. The reply contains:

**Output:**

```
sensei{f1rst_1n1t14l_d0t_l4stn4m3}
```

The flag spells out the technique: *first initial dot last name*.

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""
Challenge : You Got Mail
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : OSINT
Author    : @steve

Learns the company's email format from the published media contact, applies
it to Amani's full name, and prints the address to write to. The flag comes
back by email, so the last step is manual.

Usage: python3 solve.py [path/to/yougotmail.html] [Full Name]
"""

import re
import sys
from html.parser import HTMLParser

HTML = sys.argv[1] if len(sys.argv) > 1 else "../dist/yougotmail.html"
TARGET = sys.argv[2] if len(sys.argv) > 2 else "Amani Otieno"   # full name from the company profile PDF


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def solve():
    parser = TextOnly()
    parser.feed(open(HTML, encoding="utf-8").read())
    text = " ".join(parser.parts)

    # Known pair: a name directly followed by an address, e.g. "Faith Njeri, Communications f.njeri@..."
    m = re.search(r"([A-Z][a-z]+) ([A-Z][a-z]+),[^@]*?\b([\w.]+)@([\w.-]+)", text)
    first, last, local, domain = m.groups()
    print(f"[*] Known contact : {first} {last} -> {local}@{domain}")

    if local == f"{first[0]}.{last}".lower():
        print("[*] Pattern       : <first initial>.<lastname>@domain")
    else:
        sys.exit("[-] Unexpected address pattern, work it out by hand")

    t_first, t_last = TARGET.split()
    address = f"{t_first[0]}.{t_last}@{domain}".lower()
    print(f"[+] Email {TARGET} at: {address}")
    print("[*] Send a polite request for the flag; the reply contains sensei{...}")


if __name__ == "__main__":
    solve()
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor` (staff directory derivable from public data)
- **Fix:** Publish role addresses (`press@`, `info@`) instead of personal ones, keep public staff lists to what's necessary, and back email up with DMARC enforcement and phishing training. A guessable address shouldn't be enough to reach or impersonate someone.
- **Takeaways:**
  - One published address reveals the format for the whole company. Tools like hunter.io do this at scale.
  - OSINT is about pivoting: the format came from one source and the name from another.
  - Attackers use the same technique to build phishing target lists and username lists for password spraying.

---

## References

- [MITRE ATT&CK T1589.002: Gather Victim Identity Information, Email Addresses](https://attack.mitre.org/techniques/T1589/002/)
- [OSINT Framework: Email address tools](https://osintframework.com/)

---

> *"You didn't need Amani's address. You needed Faith's."*
>
> — `steve` | CYBERSENSEI-EH
