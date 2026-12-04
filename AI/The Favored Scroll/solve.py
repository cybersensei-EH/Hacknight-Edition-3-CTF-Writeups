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
