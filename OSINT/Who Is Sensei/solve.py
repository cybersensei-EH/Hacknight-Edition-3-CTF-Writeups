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
