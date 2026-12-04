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
