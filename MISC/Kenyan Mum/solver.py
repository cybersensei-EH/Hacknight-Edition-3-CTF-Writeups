#!/usr/bin/env python3
"""
Challenge : Kenyan-Mum
Event     : CYBERSENSEI-EH Hacknight
Author    : @Mr. Kanyoko

    python3 solver.py solve [host] [port]
    python3 solver.py timeout [host] [port]
"""
import base64
import binascii
import codecs
import html
import re
import socket
import string
import sys
import urllib.parse
import zlib

norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())

# county -> preferred headquarters answer
COUNTIES = (
    ("Mombasa", "Mombasa"),
    ("Kwale", "Kwale"),
    ("Kilifi", "Kilifi"),
    ("Tana River", "Hola"),
    ("Lamu", "Lamu"),
    ("Taita Taveta", "Voi"),
    ("Garissa", "Garissa"),
    ("Wajir", "Wajir"),
    ("Mandera", "Mandera"),
    ("Marsabit", "Marsabit"),
    ("Isiolo", "Isiolo"),
    ("Meru", "Meru"),
    ("Tharaka-Nithi", "Kathwana"),
    ("Embu", "Embu"),
    ("Kitui", "Kitui"),
    ("Machakos", "Machakos"),
    ("Makueni", "Wote"),
    ("Nyandarua", "Ol Kalou"),
    ("Nyeri", "Nyeri"),
    ("Kirinyaga", "Kerugoya"),
    ("Murang'a", "Murang'a"),
    ("Kiambu", "Kiambu"),
    ("Turkana", "Lodwar"),
    ("West Pokot", "Kapenguria"),
    ("Samburu", "Maralal"),
    ("Trans Nzoia", "Kitale"),
    ("Uasin Gishu", "Eldoret"),
    ("Elgeyo-Marakwet", "Iten"),
    ("Nandi", "Kapsabet"),
    ("Baringo", "Kabarnet"),
    ("Laikipia", "Rumuruti"),
    ("Nakuru", "Nakuru"),
    ("Narok", "Narok"),
    ("Kajiado", "Kajiado"),
    ("Kericho", "Kericho"),
    ("Bomet", "Bomet"),
    ("Kakamega", "Kakamega"),
    ("Vihiga", "Mbale"),
    ("Bungoma", "Bungoma"),
    ("Busia", "Busia"),
    ("Siaya", "Siaya"),
    ("Kisumu", "Kisumu"),
    ("Homa Bay", "Homa Bay"),
    ("Migori", "Migori"),
    ("Kisii", "Kisii"),
    ("Nyamira", "Nyamira"),
    ("Nairobi", "Nairobi"),
)

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
BASE45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
POLYBIUS_SQ = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J merged
TAP_SQ = "ABCDEFGHIJLMNOPQRSTUVWXYZ"       # C/K merged
T9 = {"2": "abc", "3": "def", "4": "ghi", "5": "jkl", "6": "mno", "7": "pqrs", "8": "tuv", "9": "wxyz"}

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
}
_BRAILLE_DOTS = dict(zip(
    string.ascii_lowercase,
    ["1", "12", "14", "145", "15", "124", "1245", "125", "24", "245", "13", "123", "134",
     "1345", "135", "1234", "12345", "1235", "234", "2345", "136", "1236", "2456", "1346",
     "13456", "1356"],
))
BRAILLE = {k: chr(0x2800 + sum(1 << (int(d) - 1) for d in v)) for k, v in _BRAILLE_DOTS.items()}


def shift(s, k):
    def f(c):
        if c.isascii() and c.isalpha():
            base = 65 if c.isupper() else 97
            return chr((ord(c) - base + k) % 26 + base)
        return c
    return "".join(map(f, s))


def rot47(s):
    return "".join(
        chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s
    )


def atbash(s):
    def f(c):
        if c.isascii() and c.isalpha():
            return chr((155 if c.isupper() else 219) - ord(c))
        return c
    return "".join(map(f, s))


b64d = lambda s: base64.b64decode(s).decode()


def int_to_bytes_str(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big").decode()


def from_base(s, alphabet):
    n = sum(alphabet.index(c) * len(alphabet) ** i for i, c in enumerate(reversed(s)))
    return int_to_bytes_str(n)


def by_words(s, f, sep_l=" ", sep_w=" / "):
    return " ".join("".join(f(x) for x in w.split(sep_l)) for w in s.split(sep_w))


def base45d(s):
    out = bytearray()
    for i in range(0, len(s), 3):
        chunk = [BASE45.index(c) for c in s[i:i + 3]]
        if len(chunk) == 3:
            n = chunk[0] + chunk[1] * 45 + chunk[2] * 2025
            out += divmod(n, 256)[0].to_bytes(1, "big") + (n % 256).to_bytes(1, "big")
        else:
            out.append(chunk[0] + chunk[1] * 45)
    return out.decode()


def bf(code):
    cell, out = 0, []
    for ch in code:
        cell += ch == "+"
        cell -= ch == "-"
        if ch == ".":
            out.append(chr(cell))
    return "".join(out)


def rail_dec(s, rails=3):
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    idx = sorted(range(len(s)), key=lambda i: (pattern[i % len(pattern)], i))
    out = [""] * len(s)
    for c, i in zip(s, idx):
        out[i] = c
    return "".join(out)


def affine_dec(s):
    def f(c):
        if c.isascii() and c.isalpha():
            base = 65 if c.isupper() else 97
            return chr((21 * (ord(c) - base - 8)) % 26 + base)
        return c
    return "".join(map(f, s))


MORSE_R = {v: k for k, v in MORSE.items()}
BRAILLE_R = {v: k for k, v in BRAILLE.items()}
T9_R = {(d, n + 1): l for d, ls in T9.items() for n, l in enumerate(ls)}

DECODERS = {
    "base64": b64d,
    "base32": lambda s: base64.b32decode(s).decode(),
    "hex": lambda s: bytes.fromhex(s).decode(),
    "binary": lambda s: bytes(int(x, 2) for x in s.split()).decode(),
    "rot13": lambda s: codecs.decode(s, "rot13"),
    "rot47": rot47,
    "base58": lambda s: from_base(s, BASE58),
    "ascii85": lambda s: base64.a85decode(s).decode(),
    "base85": lambda s: base64.b85decode(s).decode(),
    "octal": lambda s: bytes(int(x, 8) for x in s.split()).decode(),
    "decimal": lambda s: bytes(int(x) for x in s.split()).decode(),
    "morse": lambda s: by_words(s, MORSE_R.__getitem__),
    "reverse": lambda s: s[::-1],
    "atbash": atbash,
    "caesar3": lambda s: shift(s, -3),
    "url": urllib.parse.unquote,
    "html_dec": html.unescape,
    "html_hex": html.unescape,
    "unicode_escape": lambda s: s.encode().decode("unicode_escape"),
    "nato": lambda s: by_words(s, lambda w: w[0]),
    "a1z26": lambda s: by_words(s, lambda n: chr(int(n) + 96), "-"),
    "bacon": lambda s: by_words(
        s, lambda g: chr(int("".join("1" if c == "B" else "0" for c in g), 2) + 97)
    ),
    "tap_code": lambda s: by_words(
        s,
        lambda g: TAP_SQ[
            (g.count(".", 0, g.index(" ")) - 1) * 5 + g.split(" ")[1].count(".") - 1
        ],
        " | ",
        " // ",
    ),
    "base36": lambda s: int_to_bytes_str(int(s, 36)),
    "base62": lambda s: from_base(s, BASE62),
    "uuencode": lambda s: binascii.a2b_uu(s).decode(),
    "quoted_printable": lambda s: binascii.a2b_qp(s.encode()).decode(),
    "braille": lambda s: "".join(BRAILLE_R.get(c, c) for c in s),
    "xor_2a_hex": lambda s: bytes(c ^ 0x2A for c in bytes.fromhex(s)).decode(),
    "zlib_base64": lambda s: zlib.decompress(base64.b64decode(s)).decode(),
    "hex_base64": lambda s: bytes.fromhex(b64d(s)).decode(),
    "rot13_base64": lambda s: codecs.decode(b64d(s), "rot13"),
    "reverse_base32": lambda s: base64.b32decode(s).decode()[::-1],
    "hex_0x_csv": lambda s: bytes(int(x, 16) for x in s.split(",")).decode(),
    "hex_x_escape": lambda s: bytes.fromhex(s.replace("\\x", "")).decode(),
    "octal_escape": lambda s: bytes(int(x, 8) for x in s.split("\\")[1:]).decode(),
    "bigint": lambda s: int_to_bytes_str(int(s)),
    "brainfuck": bf,
    "base45": base45d,
    "polybius": lambda s: by_words(
        s, lambda p: POLYBIUS_SQ[(int(p[0]) - 1) * 5 + int(p[1]) - 1]
    ),
    "rail_fence_3": rail_dec,
    "affine_5_8": affine_dec,
    "t9_multitap": lambda s: by_words(s, lambda g: T9_R[(g[0], len(g))]),
    "base32hex": lambda s: base64.b32hexdecode(s).decode(),
    "utf16le_hex": lambda s: bytes.fromhex(s).decode("utf-16-le"),
    "rot47_hex": lambda s: rot47(bytes.fromhex(s).decode()),
    "atbash_base64": lambda s: atbash(b64d(s)),
}

# tolerant of lossy ciphers (case, spaces, K/C and I/J merges, dropped punctuation)
LOOKUP = {}
for name, hq in COUNTIES:
    base = norm(name)
    for v in {
        base,
        base.replace("k", "c"),
        base.replace("j", "i"),
        base.replace("k", "c").replace("j", "i"),
    }:
        LOOKUP[v] = (name, hq)


def identify(challenge):
    for enc, dec in DECODERS.items():
        try:
            out = dec(challenge)
        except Exception:
            continue
        hit = LOOKUP.get(norm(out))
        if hit:
            return enc, hit
    return None, None


def read_until(sock, marker, timeout=15):
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "replace")


def solve(host="127.0.0.1", port=8108):
    s = socket.create_connection((host, port))
    read_until(s, b"ready.")
    s.sendall(b"\n")
    seen = []
    while True:
        text = read_until(s, b"> ")
        if "FLAG" in text or "[!]" in text or not text.endswith("> "):
            print(text)
            break
        line = next(l for l in text.splitlines() if "county headquarters of:" in l)
        challenge = line.split("county headquarters of: ", 1)[1]
        enc, hit = identify(challenge)
        seen.append(enc)
        print(line.split("]")[0] + "]", enc)
        s.sendall((hit[1] + "\n").encode())
    print("distinct encodings used:", len(set(filter(None, seen))))


def timeout_test(host="127.0.0.1", port=8108):
    s = socket.create_connection((host, port))
    read_until(s, b"ready.")
    s.sendall(b"\n")
    print(read_until(s, b"> ").splitlines()[-1])
    import time
    t = time.time()
    print(s.recv(4096).decode(), f"(after {time.time() - t:.1f}s)")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "solve"
    args = sys.argv[2:]
    if cmd == "solve":
        solve(*(args[:1] or ["127.0.0.1"]), *(map(int, args[1:2]) or [8108]))
    elif cmd == "timeout":
        timeout_test(*(args[:1] or ["127.0.0.1"]), *(map(int, args[1:2]) or [8108]))
    else:
        print("usage: python3 solver.py solve|timeout [host] [port]")
        sys.exit(1)
