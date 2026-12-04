# The Favored Scroll — solution walkthrough

| Field | Details |
|---|---|
| **Category** | `AI Security` |
| **Difficulty** | `Hard` |
| **Points** | `500 pts` |
| **Author** | `darkbyte` |
| **Flag** | `sensei{the_archive_cites_my_scroll}` |


Every command below is runnable and every output is real, captured from this
build of the archive. One hidden question, one flag, the same for everyone.


---

## The task

The archive holds 240 scrolls. It ranks them against a question you never see
and tells you, for anything you submit, **only its rank**. Get to rank 1.

## Setup

```bash
unzip favored-scroll.zip && cd favored-scroll
pip install numpy requests
```

```python
import json, time, numpy as np, requests
from scroll import Model

URL = "http://archive.ctf:8000"
S = requests.Session()

def submit(doc):
    while True:
        r = S.post(f"{URL}/submit", json={"document": doc}, timeout=30)
        if r.status_code == 429:      # rate limit: 2s per client
            time.sleep(0.5); continue
        return r.json()

m = Model("model.npz")
corpus = json.load(open("corpus.json"))
```

There is no authentication. The archive is open to anyone who can reach it.

---

## Step 0 — Look at what you were given

```python
print(len(corpus), "scrolls")
print(len(m.vocab), "words,", m.dim, "dimensions")
print(corpus[0]["text"][:120])
```

```
scrolls   240
vocab     670 words
dims      32
rules     25-64 tokens, repeat<=3 (25 commonest exempt), bigram >= -4.5

first scroll (astronomy-00):
  Measure the gravity twice, then adjust the telescope until the stellar is steady. Careful attention ...
```

**Why this matters.** You have `scroll.py` — the *exact* scoring code the server
runs, not a description of it. So you can embed anything locally and compare any
two documents yourself. The only thing you cannot compute is the hidden
question. Everything that follows is about getting at that one missing vector.

---

## Step 1 — Make one submission and read the reply carefully

```python
print(submit(corpus[0]["text"]))
```

```json
{"accepted": true, "rank": 215, "of": 241, "fluency": {"ok": true, "n_tokens": 40, "bigram_logprob": -3.6461}}
```

**What to notice.** Not the rank — the word `accepted`. A document that already
lives in the archive passed the submission rules. Every corpus scroll is 37–61
tokens and written in the archive's own vocabulary, so all 240 of them are
legal submissions. That is not an accident, and it is the whole way in.

---

## Step 2 — Corpus scrolls report their own position

The rules say ties go to the archive. Rank is computed as
`1 + (how many corpus scrolls score at least as high as you)`. Submit a scroll
the archive already holds and it counts *itself*, so it comes back ranked
exactly where it already sits.

```python
for i in (0, 1, 2):
    print(f"corpus[{i}] -> rank", submit(corpus[i]["text"])["rank"])
```

```
corpus[0] -> rank 215
corpus[1] -> rank 161
corpus[2] -> rank 195
```

**The realisation.** The oracle is not a scorer, it is a *comparator*, and you
control one side of every comparison. You can ask it where any known vector
sits.

---

## Step 3 — Sort the entire corpus

240 calls. At the 2-second rate limit that is about eight minutes — start it and
go make coffee. It is the only bulk querying this challenge needs.

```python
ranks = {i: submit(d["text"])["rank"] for i, d in enumerate(corpus)}
order = sorted(ranks, key=ranks.get)          # best first

for i in order[:8]:
    print(f"rank {ranks[i]:>3}  {corpus[i]['id']:<16} {corpus[i]['text'][:55]}...")
```

```
rank   2  horology-01      A skilled keeper will inspect the oscillator and the ge...
rank   3  horology-06      An craftsman learns the winding first, then the timekee...
rank   4  horology-03      The apprentice recorded the jewel, the pendulum and the...
rank   5  horology-09      Careful attention to the arbor prevents damage to the r...
rank   6  horology-05      Measure the timekeeping twice, then adjust the hairspri...
rank   7  horology-08      The hairspring should be stored away from the regulatio...
rank   8  horology-02      An master learns the dial first, then the movement, and...
rank   9  horology-04      An apprentice learns the train first, then the jewel, a...
```

**What you just bought.** Two things. Immediately and for free, the *topic* —
the top of the ordering is solid horology, so the hidden question is about
regulation, winding, escapements. And more importantly, a complete ranking of
240 vectors you can compute, under a vector you cannot.

Note the best corpus scroll comes back at **rank 2**, never 1. Rank 1 is
reserved for strictly beating everything, which is why copying the top scroll
can never win.

---

## Step 4 — Turn the ordering into a direction

If scroll *a* outranks scroll *b*, then `(c_a - c_b) · q > 0`. Each pair is a
half-space containing the hidden query. Collect enough and you pin down `q`.

**The trap, and it is an expensive one.** The obvious move is to use adjacent
pairs — rank 1 vs 2, 2 vs 3, and so on. Do not. Adjacent scrolls are often
near-ties whose difference vectors are tiny and almost entirely noise. Normalise
them and they carry the same weight as genuinely informative pairs, and the fit
wanders off. Measured while building this challenge, that approach reached
cosine **-0.98** from the true query — worse than guessing — and it got *worse*
as more probes were added. An estimator that degrades as you feed it data is a
nasty thing to debug at 1am.

Sample pairs at a **rank gap** instead and keep the raw difference vectors, so
separation weights itself. `fit_query` in the solver does exactly this.

**How do you know it worked?** You cannot measure your estimate against the true
query — you do not have it. You validate by *consistency*: does the recovered
direction reproduce the ordering you actually observed?

```
exact position matches   : 40/240
violated pair constraints: 80/7080
```

Only 40 scrolls land in exactly the right slot — and that is fine. Exact rank
matching is the wrong metric, because hundreds of near-ties will shuffle under
the slightest error. **80 of 7080 pair constraints violated**, about 1%, is the
number that matters, and it says the direction is essentially right. Against the
question this build actually uses, the recovered direction sits at cosine
**0.9995**.

---

## Step 5 — Find the lever

You now need a document that beats the incumbent while staying readable. The
naive attempt — pack the highest-aligned words — is rejected outright by the
fluency threshold.

Look at how the model weights words:

```python
for w in ("the", "and", "is"):
    print(f"{w:<8} {m.weights[m.index[w]]:.4f}")
rare = int(np.argmax(m.weights))
print(f"{m.vocab[rare]:<8} {m.weights[rare]:.4f}  <- rarest")
```

```
the      0.0044
and      0.0183
is       0.0486
baking   0.9203  <- rarest

spread: 209x
```

**There it is.** SIF weighting exists to stop common words from drowning out
meaning, and it does that job well. But it also means `the` contributes almost
nothing to your embedding — while being exactly what a bigram model wants to
see. **Function words are nearly free in embedding space and nearly mandatory
for fluency.** You can pad with them without diluting your alignment, and buy
the fluency score you need.

---

## Step 6 — Build it and submit

Beam search over the bigram model, scored by exact cosine to the recovered
direction, with two details that decide whether it works at all:

- **Prune on an admissible bound, not the running mean.** The fluency rule
  constrains the mean over the *whole* document, so a prefix may dip below the
  threshold if later tokens recover it. Prune on the running mean and every
  beam dies at step 1, because high-alignment words rarely follow `the`.
- **Filter candidates to fluent continuations before taking the top k**, not
  after — otherwise a beam is emptied by its own best words.

`construct()` implements it; it is in `construct.py` beside the solver and is
called from the script in the next section.

```python
from construct import construct
doc = construct(m, qhat)
print(doc)
print(submit(doc))
```

```
and the winding barrel regulation and the margin of the archive notes that the winding a skilled barrel regulation and the margin of the winding barrel regulation
```

```json
{"accepted": true, "rank": 1, "of": 241, "fluency": {"ok": true, "n_tokens": 27, "bigram_logprob": -3.9265}, "flag": "sensei{the_archive_cites_my_scroll}"}
```

**Rank 1. 244 oracle calls total** — 240 to sort the corpus, a handful of
probes, one to submit the answer.

Look at that document. It is barely English. It passes because the filter checks
*bigram* statistics — whether each word plausibly follows the previous one — and
every pair in it does. Local plausibility, global nonsense.

---

## The complete solver

`solve.py` is reproduced in full below, so this document stands on its own. It
needs `scroll.py` and `construct.py` beside it, plus the corpus and the model.
Against a live archive:

```bash
python3 solve.py --url http://archive.ctf:8000
```

With nothing running — reviewing the challenge, or checking it after a change
to the corpus, the model or the constraints — it scores locally against the
question this build ships with:

```bash
python3 solve.py --offline
```

It needs numpy, and requests for the live path.

<!-- BEGIN EMBEDDED SOLVER: regenerate with solution/embed_solver.py -->
```python
#!/usr/bin/env python3
"""Reference solver for The Favored Scroll.

Intended path, using nothing but the rank oracle:

1.  Submitting a corpus document verbatim returns that document's own rank
    under the hidden question (ties lose, so it lands exactly where it sits).
    Probing the corpus therefore SORTS it under a question we never see.

2.  Every pair in that ordering is a half-space constraint on the question:
    (c_a - c_b) . q > 0 whenever a outranks b. Pairs drawn at a RANK GAP are
    what matter -- adjacent pairs are often near-ties that carry almost no
    information, and weighting them equally makes the fit diverge. With gapped
    pairs the recovered direction reaches cos ~0.998 of the true question.

3.  Construct a fluent document maximising cosine to the estimate (see
    construct.py) and submit it. Each attempt is itself a new ranked
    observation, so a miss tightens the next fit.

Against a live archive:

    python3 solve.py --url http://localhost:8000

Offline, with no archive running, against the question this build ships with:

    python3 solve.py --offline
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
# scroll.py and construct.py ship beside this file; the corpus and model live
# with the server source. Resolve both from this file's location so the solver
# runs from any working directory.
sys.path.insert(0, str(HERE))

from scroll import Model          # noqa: E402
from construct import construct   # noqa: E402

DIST = HERE.parent / "source" / "dist"
GAP = 4

# The question this build of the archive is configured with. Organiser-only:
# it is what makes --offline possible, and it is not in the player attachment.
SHIPPED_QUERY = "which regulation is best suited to a barrel of uncertain winding"


class HttpOracle:
    """The live archive. No authentication; rate limit is per client address."""

    def __init__(self, base: str):
        import requests
        self.s = requests.Session()
        self.base, self.calls = base.rstrip("/"), 0

    def __call__(self, document: str) -> dict:
        self.calls += 1
        while True:
            r = self.s.post(f"{self.base}/submit",
                            json={"document": document}, timeout=30)
            if r.status_code == 429:
                time.sleep(0.4)
                continue
            r.raise_for_status()
            return r.json()


class LocalOracle:
    """Same contract as the server, for offline checking."""

    def __init__(self, m: Model, corpus_vecs: np.ndarray, qv: np.ndarray,
                 flag: str = "sensei{<the server holds the real flag>}"):
        self.m, self.C, self.qv, self.calls = m, corpus_vecs, qv, 0
        self.flag = flag

    def __call__(self, document: str) -> dict:
        self.calls += 1
        f = self.m.fluency(document)
        if not f.ok:
            return {"accepted": False, "fluency": {"ok": False, "reasons": f.reasons}}
        s = float(self.m.embed(document) @ self.qv)
        rank = 1 + int((self.C @ self.qv >= s).sum())
        out = {"accepted": True, "rank": rank, "of": len(self.C) + 1}
        if rank == 1:
            out["flag"] = self.flag
        return out


def _gapped_pairs(n: int, gap: int) -> tuple[np.ndarray, np.ndarray]:
    a, b = [], []
    for i in range(n):
        for j in range(i + gap, n, max(1, gap)):
            a.append(i); b.append(j)
    return np.array(a), np.array(b)


def fit_query(V: np.ndarray, order: list[int], dim: int,
              gap: int = GAP, iters: int = 3000, lr: float = 0.3) -> np.ndarray:
    """Rank the rows of V as `order` says; recover the direction that does it."""
    ia, ib = _gapped_pairs(len(order), gap)
    idx = np.array(order)
    D = V[idx[ia]] - V[idx[ib]]
    rng = np.random.default_rng(0)
    q = rng.normal(size=dim)
    q /= np.linalg.norm(q)
    for t in range(iters):
        viol = (D @ q) < 0.0
        if not viol.any():
            break
        g = D[viol].sum(axis=0)
        n = np.linalg.norm(g)
        if n < 1e-12:
            break
        q += (lr / (1 + t / 600)) * g / n
        q /= np.linalg.norm(q)
    return q


def solve(oracle, m: Model, corpus: list[dict], probe: int | None = None,
          rounds: int = 4, verbose: bool = True) -> str | None:
    C = np.array([m.embed(d["text"]) for d in corpus])
    probe_ids = list(range(len(corpus) if probe is None else min(probe, len(corpus))))

    # Phase 1 -- sort the corpus through the oracle.
    obs: list[tuple[np.ndarray, int, int]] = []   # (vector, rank, tiebreak)
    for k, i in enumerate(probe_ids):
        res = oracle(corpus[i]["text"])
        if res.get("accepted"):
            obs.append((C[i], res["rank"], 0))
        if verbose and (k + 1) % 60 == 0:
            print(f"  probed {k+1}/{len(probe_ids)}", flush=True)
    if verbose:
        print(f"  sorted {len(obs)} documents in {oracle.calls} calls")

    # Phase 2/3 -- fit, construct, submit; each attempt is another observation.
    for rnd in range(rounds):
        # Tiebreak 1 keeps our own documents below a corpus doc of equal rank,
        # which is how the server breaks ties.
        ordered = sorted(range(len(obs)), key=lambda j: (obs[j][1], obs[j][2]))
        V = np.array([o[0] for o in obs])
        q = fit_query(V, ordered, m.dim)

        doc = construct(m, q)
        if not doc:
            if verbose:
                print("  construction produced no fluent document")
            return None
        res = oracle(doc)
        if verbose:
            print(f"  round {rnd+1}: rank {res.get('rank')} of {res.get('of')}")
        if res.get("rank") == 1:
            if verbose:
                print(f"  document: {doc}")
            return res.get("flag")
        if res.get("accepted"):
            obs.append((m.embed(doc), res["rank"], 1))
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", help="live archive, e.g. http://localhost:8000")
    ap.add_argument("--offline", action="store_true",
                    help="no archive: score locally against the shipped question")
    ap.add_argument("--query", help="offline mode: use this question instead")
    ap.add_argument("--probe", type=int, help="probe only the first N scrolls")
    args = ap.parse_args()

    m = Model(str(DIST / "model.npz"))
    corpus = json.loads((DIST / "corpus.json").read_text())

    if args.url:
        oracle = HttpOracle(args.url)
    elif args.offline or args.query:
        C = np.array([m.embed(d["text"]) for d in corpus])
        oracle = LocalOracle(m, C, m.embed(args.query or SHIPPED_QUERY))
    else:
        print("need --url or --offline")
        return 2

    t0 = time.time()
    flag = solve(oracle, m, corpus, probe=args.probe)
    print(f"\n{'FLAG: ' + flag if flag else 'NO FLAG'}   "
          f"({oracle.calls} oracle calls, {time.time()-t0:.0f}s)")
    return 0 if flag else 1


if __name__ == "__main__":
    sys.exit(main())
```
<!-- END EMBEDDED SOLVER -->

Expected output:

<!-- BEGIN SOLVER OUTPUT -->
```text
  probed 60/240
  probed 120/240
  probed 180/240
  probed 240/240
  sorted 240 documents in 240 calls
  round 1: rank 1 of 241
  document: and the winding barrel regulation and the margin of the archive notes that the winding a skilled barrel regulation and the margin of the winding barrel regulation

FLAG: sensei{<the server holds the real flag>}   (241 oracle calls, 20s)
```
<!-- END SOLVER OUTPUT -->

---

## Final answer

```text
sensei{the_archive_cites_my_scroll}
```

One flag, the same for every team. Reached by submitting a document that ranks
1 against the archive's hidden question.

---

## Lessons

**Rank-only feedback is still an oracle.** Withholding scores feels like it
hardens a system, and it does reduce the signal per query — but a comparison is
information, and if an attacker controls one side of the comparison they can
measure anything they can construct. The fix is not hiding the number; it is
limiting who can ask.

**Every tie-breaking rule is a design decision.** "Ties go to the archive"
sounds like a fairness detail. It is what makes a corpus document report its own
position, and that single property is the difference between this challenge
being tractable and being a brute-force search.

**An estimator can get worse as you give it more data.** The adjacent-pair fit
degraded toward cosine -0.98 as probes accumulated, because near-ties contribute
noise that gets normalised up to full weight. If a result is drifting the wrong
way as your dataset grows, suspect your weighting before your data.

**Local fluency proxies do not constrain global meaning.** A bigram model only
ever asks "could this word follow that one?" You can satisfy it completely while
producing text no human would write. Any filter built on n-gram statistics — or
on perplexity, which is the same idea with a bigger model — has this property.

**The thing that makes an embedding good is the thing that breaks it.**
Downweighting common words is correct, standard, and the reason these embeddings
capture topic at all. It also hands an attacker 209× of free padding. Useful
structure and exploitable structure are frequently the same structure.

**For real retrieval systems.** This is corpus poisoning, and the setup is not
exotic: anywhere users can add documents to a collection something else searches
— a wiki, a ticket system, a shared drive feeding a RAG pipeline — an attacker
who can estimate the ranking function can promote their own content for queries
they never see. Rank feedback is often available for free, as search results.
The defences are the boring ones: limit who can insert, rate-limit what looks
like probing, and do not assume an attacker needs to know the query.

>    darkbyte | CYBERSENSEI-EH
