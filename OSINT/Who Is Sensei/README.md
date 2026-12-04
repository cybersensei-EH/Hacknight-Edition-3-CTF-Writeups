# Who Is Sensei?

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Group**          | `CYBERSENSEI-EH`                     |
| **Category**       | `OSINT`                              |
| **Difficulty**     | `Easy` (Q1–Q2) to `Medium` (Q4, Q7–Q8) |
| **Points**         | `1250 pts` (8 questions, 100–200 each) |
| **Author**         | `steve`                             |
| **Flag**           | `sensei{REDACTED}` (×8)              |

---

## Synopsis

A series of eight recon questions about the event's own domain, `cybersenseieh.com`. Every answer comes from public DNS records or WHOIS: who runs the nameservers, when the domain was registered, which CDN fronts the website, how mail is routed, and which email-security record is missing. No scanning is needed or allowed. The series teaches the passive recon you'd do first on any real target.

| # | Question | Record | Points |
|---|----------|--------|:------:|
| 1 | Who Holds the Map? | NS | 100 |
| 2 | Birth Certificate | WHOIS | 100 |
| 3 | Behind the Curtain | CNAME | 150 |
| 4 | Edge Address | CNAME | 200 |
| 5 | Last in Line | MX | 150 |
| 6 | Soft Touch | TXT (SPF) | 150 |
| 7 | Nobody Home | MX | 200 |
| 8 | Missing Guard | TXT (DMARC) | 200 |

---

## Skills Required

- Running `dig` (or `nslookup`) and `whois`
- Knowing what a domain name is

## Skills Learned

- Reading NS, CNAME, MX and TXT records
- How MX preference decides which mail server is tried first and last
- What SPF and DMARC do, and what a missing DMARC record allows
- Fingerprinting providers (Namecheap, CloudFront) from hostnames

---

## Environment Setup

No instance is needed. Everything is a public lookup.

```bash
sudo apt install dnsutils whois   # dig + whois on Debian/Ubuntu/Kali
```

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `dig` | Query NS, CNAME, MX and TXT records |
| `whois` | Registration date and registrar |
| [dnschecker.org](https://dnschecker.org) / [mxtoolbox.com](https://mxtoolbox.com) | Browser alternatives |

---

## Enumeration

### Initial Reconnaissance

All we're given is the domain name. Start by pulling the main record types:

```bash
$ dig +short cybersenseieh.com NS
dns2.registrar-servers.com.
dns1.registrar-servers.com.

$ dig +short www.cybersenseieh.com CNAME
d171cgvkxr8kob.cloudfront.net.

$ dig +short cybersenseieh.com MX
10 eforward1.registrar-servers.com.
10 eforward2.registrar-servers.com.
10 eforward3.registrar-servers.com.
15 eforward4.registrar-servers.com.
20 eforward5.registrar-servers.com.

$ dig +short cybersenseieh.com TXT
"v=spf1 include:spf.efwd.registrar-servers.com ~all"

$ dig +short _dmarc.cybersenseieh.com TXT
                                         ← (empty)

$ whois cybersenseieh.com | grep -E 'Creation Date|Registrar:'
   Registrar: NameCheap, Inc.
   Creation Date: 2026-11-04T23:45:24Z
```

### Analyzing Source / Challenge Files

**Key observations so far:**

1. `registrar-servers.com` is Namecheap's infrastructure (nameservers *and* mail)
2. `www` doesn't have its own A record. It's an alias (CNAME) to a CloudFront hostname
3. All mail servers are `eforward*` hosts. There are no mailboxes, only forwarding
4. SPF ends in `~all`, and there is **no** `_dmarc` record

---

## Vulnerability Analysis

### Finding the Bug

The first seven questions are about reading records correctly. Question 8 is a real misconfiguration:

```
v=spf1 include:spf.efwd.registrar-servers.com ~all
                                              ↑ ~ = softfail: unauthorised senders are
                                                marked suspicious, not rejected
_dmarc.cybersenseieh.com  → no record
                            ↑ no DMARC policy, so receivers get no instruction to reject
                              or quarantine mail that fails SPF/DKIM
```

SPF on its own checks only the hidden envelope sender, not the `From:` address people see. DMARC ties the visible `From:` domain to SPF/DKIM results and tells receivers what to do on failure. Without it, and with only a softfail SPF, mail spoofing `@cybersenseieh.com` is far more likely to reach an inbox.

**Root cause:** No DMARC record, combined with a soft (`~all`) SPF policy.

---

## Exploitation

### Step 1: Who Holds the Map? (NS)

The nameservers are `dns1/dns2.registrar-servers.com`. `registrar-servers.com` is Namecheap's default DNS (BasicDNS), confirmed by WHOIS listing NameCheap, Inc. as the registrar.

`sensei{namecheap}`

### Step 2: Birth Certificate (WHOIS)

`Creation Date: 2026-11-04T23:45:24Z`, so the date part is the answer. (In Nairobi, UTC+3, it was already 5 November, but WHOIS dates are UTC and the question asks for the registry date.)

`sensei{2026-11-04}`

### Step 3: Behind the Curtain (CNAME → CDN)

`www` is a CNAME to `d171cgvkxr8kob.cloudfront.net`. `*.cloudfront.net` is Amazon CloudFront, AWS's CDN.

`sensei{cloudfront}`

### Step 4: Edge Address (CloudFront ID)

CloudFront distribution hostnames have the form `<distribution-id>.cloudfront.net`. The unique part is the label before `.cloudfront.net`.

`sensei{d171cgvkxr8kob}`

### Step 5: Last in Line (MX preference)

MX records are tried in order of **lowest preference number first**. Servers that share a number are tried in random order between themselves.

```
10 eforward1/2/3   ← tried first (load-balanced)
15 eforward4       ← fallback
20 eforward5       ← tried last
```

`sensei{eforward5}`

### Step 6: Soft Touch (SPF qualifier)

The SPF record ends in `~all`. Qualifiers: `+` pass, `-` fail, `~` **softfail**, `?` neutral.

`sensei{softfail}`

### Step 7: Nobody Home (MX → forwarding)

All MX hosts are `eforwardN.registrar-servers.com`, and SPF includes `spf.efwd.registrar-servers.com`. That's Namecheap's free **email forwarding** service: it accepts mail for the domain and forwards it to other inboxes. Nothing is stored at the domain.

`sensei{email_forwarding}`

### Step 8: Missing Guard (DMARC)

```bash
$ dig +short _dmarc.cybersenseieh.com TXT
$                                     ← no record
```

`sensei{dmarc}`

**Dead end:** checking DKIM. DKIM keys live at `<selector>._domainkey.<domain>`, and you can't list selectors through DNS. A missing answer for a guessed selector proves nothing, so DMARC, which has one fixed location, is the record that is provably missing.

### Getting the Flag

```bash
$ python3 solve.py
[*] NS    : ['dns2.registrar-servers.com.', 'dns1.registrar-servers.com.']
[+] 1. Who Holds the Map?   sensei{namecheap}
[+] 2. Birth Certificate    sensei{2026-11-04}
[*] www   : ['d171cgvkxr8kob.cloudfront.net.']
[+] 3. Behind the Curtain   sensei{cloudfront}
[+] 4. Edge Address         sensei{d171cgvkxr8kob}
[*] MX    : [(10, 'eforward1.registrar-servers.com.'), (10, 'eforward2.registrar-servers.com.'), (10, 'eforward3.registrar-servers.com.'), (15, 'eforward4.registrar-servers.com.'), (20, 'eforward5.registrar-servers.com.')]
[+] 5. Last in Line         sensei{eforward5}
[*] SPF   : v=spf1 include:spf.efwd.registrar-servers.com ~all
[+] 6. Soft Touch           sensei{softfail}
[+] 7. Nobody Home          sensei{email_forwarding}
[*] DMARC : none
[+] 8. Missing Guard        sensei{dmarc}
```

**Output:**

```
sensei{namecheap}
sensei{2026-11-04}
sensei{cloudfront}
sensei{d171cgvkxr8kob}
sensei{eforward5}
sensei{softfail}
sensei{email_forwarding}
sensei{dmarc}
```

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""
Challenge : Who Is Sensei? (8-question DNS recon series)
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : OSINT
Author    : @steve

Answers all eight questions with live, public lookups only (dig + whois).
No scanning: every query here is one a normal mail server or browser makes.

Usage: python3 solve.py [domain]
"""

import re
import subprocess
import sys

DOMAIN = sys.argv[1] if len(sys.argv) > 1 else "cybersenseieh.com"


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def dig(name, rtype):
    return [l.strip() for l in run("dig", "+short", name, rtype).splitlines() if l.strip()]


def flag(n, title, answer):
    print(f"[+] {n}. {title:<20} sensei{{{answer}}}")


def solve():
    # 1. Nameservers: dns1/dns2.registrar-servers.com belong to Namecheap.
    ns = dig(DOMAIN, "NS")
    print(f"[*] NS    : {ns}")
    flag(1, "Who Holds the Map?", "namecheap" if any("registrar-servers.com" in n for n in ns) else "?")

    # 2. Registration date from WHOIS.
    m = re.search(r"Creation Date:\s*(\d{4}-\d{2}-\d{2})", run("whois", DOMAIN))
    flag(2, "Birth Certificate", m.group(1) if m else "?")

    # 3 + 4. www is a CNAME to <id>.cloudfront.net.
    cname = dig(f"www.{DOMAIN}", "CNAME")
    print(f"[*] www   : {cname}")
    cf = next((c for c in cname if "cloudfront.net" in c), "")
    flag(3, "Behind the Curtain", "cloudfront" if cf else "?")
    flag(4, "Edge Address", cf.split(".")[0] if cf else "?")

    # 5. MX: lower preference = tried first, so the highest number is tried last.
    mx = sorted((int(p), h) for p, h in (r.split() for r in dig(DOMAIN, "MX")))
    print(f"[*] MX    : {mx}")
    flag(5, "Last in Line", mx[-1][1].split(".")[0])

    # 6. SPF 'all' qualifier: ~all = softfail, -all = fail, ?all = neutral.
    spf = next((t.strip('"') for t in dig(DOMAIN, "TXT") if "v=spf1" in t), "")
    print(f"[*] SPF   : {spf}")
    qual = {"~": "softfail", "-": "fail", "?": "neutral", "+": "pass"}
    q = re.search(r"([~\-?+])all", spf)
    flag(6, "Soft Touch", qual[q.group(1)] if q else "?")

    # 7. eforwardN.registrar-servers.com is Namecheap's free email forwarding.
    flag(7, "Nobody Home", "email_forwarding" if any("eforward" in h for _, h in mx) else "?")

    # 8. DMARC lives at _dmarc.<domain>. No record = no policy against spoofing.
    dmarc = dig(f"_dmarc.{DOMAIN}", "TXT")
    print(f"[*] DMARC : {dmarc or 'none'}")
    flag(8, "Missing Guard", "dmarc" if not dmarc else "?")


if __name__ == "__main__":
    solve()
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-290 — Authentication Bypass by Spoofing` (no DMARC, softfail SPF)
- **Fix:** Publish a DMARC record. Start with monitoring, then enforce:
  ```
  _dmarc.cybersenseieh.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@cybersenseieh.com"
  # after reviewing reports:
  _dmarc.cybersenseieh.com.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@cybersenseieh.com"
  ```
  Once every legitimate sender is listed, tighten SPF from `~all` to `-all`.
- **Takeaways:**
  - DNS is public by design. Recon starts here because it's free, quiet and in scope almost everywhere.
  - Hostnames give away providers: `registrar-servers.com` means Namecheap, `cloudfront.net` means AWS.
  - SPF, DKIM and DMARC work together, and DMARC is the one that actually stops `From:` spoofing.

---

## References

- [RFC 7489: DMARC](https://datatracker.ietf.org/doc/html/rfc7489)
- [RFC 7208: SPF](https://datatracker.ietf.org/doc/html/rfc7208), section 4.6.2 (qualifiers)
- [RFC 5321: SMTP](https://datatracker.ietf.org/doc/html/rfc5321), section 5.1 (MX preference ordering)
- [Namecheap: email forwarding](https://www.namecheap.com/support/knowledgebase/article.aspx/308/2214/how-to-set-up-free-email-forwarding/)

---

> *"Recon is just asking the internet questions it has already agreed to answer."*
>
> — `steve` | CYBERSENSEI-EH
