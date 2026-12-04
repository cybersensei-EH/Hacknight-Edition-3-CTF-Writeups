# Kenyan Mum

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Category**       | `Misc`                               |
| **Difficulty**     | `Hard`                               |
| **Points**         | `350 pts`                            |
| **Author**         | `Mr. Kanyoko`                       |
| **Flag**           | `sensei{hehaaaa_ar3_n0t_Ev3n_rud3_pe0pl3}` |

---

## Synopsis

Kenyan-Mum is Cybersensei’s “talent acquisition” interview over TCP. You connect, press ENTER, and face all **47 Kenyan counties** in a random order. Every county name arrives in a **different encoding**; Base64 one moment, Braille the next, Brainfuck after that. Your job is not to name the county. You must name its **county headquarters**, before the per-question timer expires. The timer drops from 10s → 7s → 4s as you climb the board. One wrong answer or one timeout ends the interview. Clear all 47 and the flag is yours.

In short: this is not a “decode once in CyberChef” puzzle. It is a **scripting race** against a rotating encoding deck.

---

## Skills Required

- Comfortable Python 3 (sockets, string/bytes handling)
- Recognising common encodings and classic ciphers by eye
- Basic Kenyan geography (or a lookup table prepared beforehand)
- Willingness to automate instead of solving by hand under pressure

## Skills Learned

- Encoding is reversible; but **47 formats under a shrinking timer** force automation
- How to build a tolerant “identify → decode → answer” loop
- Why lossy ciphers (Polybius I/J, Tap Code C/K) need fuzzy matching
- Why a headquarters lookup table matters as much as the decoders

---

## Enumeration

### Initial Reconnaissance

Connecting to the service prints a recruitment-style banner and waits for ENTER:

```text
CYBERSENSEI-EH  //  TALENT ACQUISITION  //  TECHNICAL ROUND

>>>  K E N Y A N - M U M  <<<

- 47 counties. For each one, name its county headquarters.
- Every county reaches you disguised, and no two disguises are alike.
- The clock is running on every question, and it will get less forgiving.
- One wrong answer or one missed deadline ends the interview.
```

![Challenge banner over netcat](assets/03-banner-nc-intro.png)

After ENTER, questions look like:

```text
[Q01/47 | 10s] What is the county headquarters of: <encoded blob>
>
```

**Key observations:**

1. The prompt always asks for the **headquarters**, not the county name.
2. The timer is printed on every question (`10s` → later `7s` → `4s`).
3. The encoding changes every question; no two disguises repeat in one session.
4. Manual solving dies at the 4-second tier — scripting is the intended path.

### How the round is structured

| Questions | Time per Q | Notes |
|-----------|------------|-------|
| 1–15 | 10 seconds | Warm-up pace |
| 16–30 | 7 seconds | Tier message from Cybersensei |
| 31–47 | 4 seconds | Real interview pressure |

![How the challenge plays](assets/01-how-it-plays.png)

Wrong answer **or** timeout → session over. Answers are **case- and punctuation-insensitive** (`ol kalou`, `Ol'Kalou`, and `olkalou` all count for Nyandarua).

---

## Vulnerability Analysis

### Finding the Bug

There is no classic web/pwn “bug” here. The pressure point is **design**:

1. **47 unique encodings per connection**: you cannot memorise one recipe.
2. **Shrinking timer**: human typing cannot keep up at 4 seconds, especially over the network.
3. **Answer domain is HQs**: decoding the county is only half the job; you still need the correct headquarters string.

**Root cause (from a player’s lens):** the challenge is solvable only by recognising that encoding is reversible *and* that recognition + HQ lookup must be automated end to end.

![Encoding families and operational notes](assets/02-encodings-and-checks.png)

The 47 disguises fall into useful buckets while you build the solver:

| Family | Examples |
|--------|----------|
| Common encodings | `base64`, `base32`, `hex`, `binary`, `octal`, `rot13`, `rot47`, `url`, HTML entities |
| Numeric / escaped | `base36/45/58/62`, `bigint`, `\x` / `\u` escapes, `0x` CSV |
| Classic ciphers | Morse, Caesar, Atbash, Affine, Rail Fence, Polybius, Tap Code, Bacon, A1Z26, NATO, T9 |
| Odd / chained | Brainfuck, Braille, uuencode, quoted-printable, `zlib+base64`, `rot13+base64`, … |

### Dead ends (teachable failures)

1. **CyberChef-only workflow** — great for learning one encoding; fatal once questions arrive every few seconds.
2. **Answering the county name** — prompt says headquarters. `Nakuru` works when HQ == county name; `Tana River` does not (HQ is `Hola`).
3. **Exact-string decode on lossy grids** — Tap Code merges **C/K**; Polybius merges **I/J**. `Kajiado` can decode looking like `KAIIADO`. A strict equality check fails; a normalised fuzzy lookup succeeds.
4. **Ignoring latency** — the clock is on the server. Network jitter can burn a 4s window even with a correct answer mid-flight.

---

## Exploitation

The winning model is simple:

> **Receive challenge → try every decoder → normalise output → map county → send HQ → repeat.**

You do not need to identify the encoding first. You need a decoder that **lands on a known county name**.

### Step 1: Build the headquarters table

Prepare a map of county → headquarters. Examples that trip people:

| County | Headquarters |
|--------|--------------|
| Taita Taveta | Voi |
| Tana River | Hola |
| Makueni | Wote |
| Kirinyaga | Kerugoya *(Kutus also accepted)* |
| Tharaka-Nithi | Kathwana |
| Nyandarua | Ol Kalou |
| Vihiga | Mbale |

Store normalised forms (strip non-alphanumerics, lowercase) so `Ol'Kalou` and `ol kalou` collide to the same key.

### Step 2: Implement one decoder per encoding

Mirror every disguise with a decoder. A few teaching samples:

**Rail Fence (3 rails)**: rebuild the zigzag index order, then place ciphertext characters back onto the plaintext positions:

```python
def rail_dec(s, rails=3):
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    idx = sorted(range(len(s)), key=lambda i: (pattern[i % len(pattern)], i))
    out = [""] * len(s)
    for c, i in zip(s, idx):
        out[i] = c
    return "".join(out)
```

**Brainfuck (this challenge’s flavour)** — a simple cell-delta stream (`+` / `-` / `.`):

```python
def bf(code):
    cell, out = 0, []
    for ch in code:
        cell += ch == "+"
        cell -= ch == "-"
        if ch == ".":
            out.append(chr(cell))
    return "".join(out)
```

**Affine (a=5, b=8)** — decrypt with modular inverse of 5 mod 26 (which is 21):

```python
# plaintext = 21 * (cipher - 8)  (mod 26)
```

**Lossy grids** — after decode, normalise and also try `k↔c` / `j↔i` variants so Polybius/Tap survivors still hit the county table.

![Solver script excerpt](assets/04-solver-script-excerpt.png)

### Step 3 — Identify by brute-force decode

```python
def identify(challenge):
    for enc, dec in DECODERS.items():
        try:
            out = dec(challenge)
        except Exception:
            continue
        hit = LOOKUP.get(norm(out))
        if hit:
            return enc, hit   # hit = (county_name, headquarters)
    return None, None
```

Why this works: encoders are diverse enough that a wrong decoder almost never lands on a valid normalised county name. When one does, you trust it and answer with the HQ.

### Step 4 — Drive the TCP session

1. Connect.
2. Read until the banner finishes (`ready.`).
3. Send ENTER (`\n`).
4. Loop: read until `> `, parse the challenge, identify, send `HQ\n`.
5. Stop when the response prints `FLAG` or a failure marker.

```python
def solve(host, port):
    s = socket.create_connection((host, port))
    read_until(s, b"ready.")
    s.sendall(b"\n")
    while True:
        text = read_until(s, b"> ")
        if "FLAG" in text or "[!]" in text or not text.endswith("> "):
            print(text)
            break
        line = next(
            l for l in text.splitlines()
            if "county headquarters of:" in l
        )
        challenge = line.split("county headquarters of: ", 1)[1]
        enc, hit = identify(challenge)
        print(line.split("]")[0] + "]", enc)
        s.sendall((hit[1] + "\n").encode())
```

### Getting the Flag

```bash
python3 solver.py solve <host> <port>
```

**Output (shape):**

```text
[Q01/47 | 10s] decimal
[Q02/47 | 10s] atbash_base64
...
[Q47/47 | 4s] xor_2a_hex

[+] 47/47. Cybersensei is impressed.
[+] Welcome to the team, operative.

    FLAG: sensei{REDACTED}

distinct encodings used: 43
```

![Full automated solve](assets/05-full-solve-flag.png)

> Keep the flag redacted in published writeups until organizers open disclosure.

---

## Full Solver Script

The complete solver sits beside this walkthrough: [`solver.py`](solver.py).

It is self-contained — county → HQ table, alphabets, all 47 decoders, and the TCP driver. No challenge source required.

```bash
python3 solver.py solve <host> <port>
python3 solver.py timeout <host> <port>   # watch a single question expire
```

---

## Mitigation / Lessons Learned

- **For players:** If the clock is shorter than human cognition, stop clicking and start scripting. Build the lookup table *before* the timer starts.
- **For builders:** Lossy encodings need documented accepted answers so graders and solvers stay fair. Account for network latency on tight timers.
- **For engineers:** Encoding is not confidentiality. Stacking Base64, hex, and ROT does not protect secrets — it only slows someone without a decoder dictionary.

| Topic | Takeaway |
|-------|----------|
| Encoding vs encryption | Reversible transforms without a secret key are not protection |
| Fuzzy matching | Normalise aggressively when the cipher alphabet collapses letters |
| Automation | The 4-second tier is the real exam — your script *is* the exploit |

---

## References

- [Kenya counties & headquarters (overview)](https://en.wikipedia.org/wiki/Counties_of_Kenya) — verify HQ spellings
- [CyberChef](https://gchq.github.io/CyberChef/) — handy while prototyping individual decoders
- Python [`base64`](https://docs.python.org/3/library/base64.html) / [`binascii`](https://docs.python.org/3/library/binascii.html) / [`codecs`](https://docs.python.org/3/library/codecs.html)

---

> *"Forty-seven counties. Forty-seven masks. The interview was never about memory — it was about whether you can teach a machine to see."*
>
> Mr. Kanyoko | CYBERSENSEI-EH
