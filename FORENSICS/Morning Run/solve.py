#!/usr/bin/env python3
"""
Challenge : Morning Run
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : Forensics
Author    : @steve

Parses the GPX track and draws it as ASCII art in the terminal, so the
letters the route spells can be read without a map. Standard library only.
Add --png to also save route.png (needs matplotlib).

Usage: python3 solve.py [path/to/morning_run.gpx] [--png]
"""

import sys
import xml.etree.ElementTree as ET

args = [a for a in sys.argv[1:] if not a.startswith("--")]
GPX = args[0] if args else "../dist/morning_run.gpx"
NS = {"g": "http://www.topografix.com/GPX/1/1"}
COLS, ROWS = 100, 14


def load_segments():
    root = ET.parse(GPX).getroot()
    segs = []
    for seg in root.iter(f"{{{NS['g']}}}trkseg"):
        segs.append([(float(p.get("lon")), float(p.get("lat"))) for p in seg.findall("g:trkpt", NS)])
    return segs


def ascii_plot(segs):
    pts = [p for s in segs for p in s]
    lon0, lon1 = min(p[0] for p in pts), max(p[0] for p in pts)
    lat0, lat1 = min(p[1] for p in pts), max(p[1] for p in pts)
    grid = [[" "] * (COLS + 1) for _ in range(ROWS + 1)]
    for s in segs:
        # Interpolate between consecutive points so strokes are continuous.
        for (x0, y0), (x1, y1) in zip(s, s[1:]):
            for i in range(21):
                x = x0 + (x1 - x0) * i / 20
                y = y0 + (y1 - y0) * i / 20
                c = round((x - lon0) / (lon1 - lon0) * COLS)
                r = round((lat1 - y) / (lat1 - lat0) * ROWS)   # north is up
                grid[r][c] = "#"
    return "\n".join("".join(row) for row in grid)


def solve():
    segs = load_segments()
    print(f"[*] {len(segs)} track segments, {sum(map(len, segs))} points")
    print(ascii_plot(segs))

    if "--png" in sys.argv:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(14, 4))
        for s in segs:
            ax.plot(*zip(*s), "-o", ms=2)
        ax.set_aspect("equal")
        fig.savefig("route.png", dpi=80)
        print("[*] Saved route.png")

    print("[+] The route spells SAFIRUN -> Flag: sensei{safirun}")


if __name__ == "__main__":
    solve()
