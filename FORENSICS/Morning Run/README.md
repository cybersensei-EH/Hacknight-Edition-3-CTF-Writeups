# Morning Run

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Group**          | `CYBERSENSEI-EH`                     |
| **Category**       | `Forensics`                          |
| **Difficulty**     | `Easy`                               |
| **Points**         | `100 pts`                            |
| **Author**         | `steve`                             |
| **Flag**           | `sensei{REDACTED}`                   |

---

## Synopsis

Amani exported a morning run as a GPX file with the description *"the route says it all"*. The track is made of 11 separate segments that, drawn on a map, spell out a word in capital letters. Plotting the route gives `SAFIRUN`, which is the flag in lowercase.

---

## Skills Required

- Opening an XML file in a text editor
- Using an online map/GPX viewer, or basic Python

## Skills Learned

- The GPX format: tracks, segments, track points
- Turning raw coordinates into a picture (GPS art)
- Fitness exports reveal where and when someone was, down to the second

---

## Environment Setup

No instance is needed. The only file is `morning_run.gpx`.

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `Text editor / head` | Read the raw XML |
| [gpx.studio](https://gpx.studio) or `Google My Maps` | Draw the track on a map |
| Python (`xml.etree`, optional `matplotlib`) | Plot the track offline |

---

## Enumeration

### Initial Reconnaissance

```bash
$ head -12 morning_run.gpx
<?xml version="1.0" encoding="UTF-8"?>
<gpx version="1.1" creator="Strava-ish Exporter 2.3" xmlns="http://www.topografix.com/GPX/1/1">
<metadata><name>Morning Run</name><desc>easy 5k before standup. the route says it all</desc>
<author><name>Amani Otieno</name></author><time>2026-11-26T03:15:00Z</time></metadata>
<trk><name>Morning Run</name><type>running</type>
<trkseg>
<trkpt lat="-1.292308" lon="36.789801"><ele>1659</ele><time>2026-11-26T03:15:00Z</time></trkpt>
<trkpt lat="-1.292296" lon="36.789487"><ele>1657</ele><time>2026-11-26T03:15:12Z</time></trkpt>
...
```

GPX is plain XML: a `<trk>` (track) holds `<trkseg>` (segments), and each segment holds `<trkpt>` points with latitude, longitude, elevation and time.

### Analyzing Source / Challenge Files

```bash
$ grep -c '<trkseg>' morning_run.gpx
11
$ grep -c '<trkpt' morning_run.gpx
167
```

**Key observations so far:**

1. A real run is usually **one** continuous segment. This one has **11**, so the "runner" lifts the pen between strokes.
2. The first segment moves along an almost constant latitude (`-1.2923…`) while longitude changes steadily: a straight horizontal line, like the top bar of a letter.
3. All points sit inside a small box in western Nairobi (about 2 km × 300 m).
4. Grepping the file for `sensei` or Base64 finds nothing. The data is the shape itself.

---

## Vulnerability Analysis

### Finding the Bug

There is no hidden string. The message is encoded in the **geometry** of the track. Each `<trkseg>` is one pen stroke. Drawn with longitude on the x-axis and latitude on the y-axis (north up), the strokes form capital letters, as in Strava "GPS art".

```
<trkseg>  ← stroke 1: the S, drawn as one continuous path
<trkseg>  ← strokes 2-3: the A (outline, then crossbar)
...       ← 11 strokes in total for S-A-F-I-R-U-N
```

**Root cause:** Information encoded in location data, which only becomes readable once it is drawn.

---

## Exploitation

### Step 1: Draw the route

Drag `morning_run.gpx` into [gpx.studio](https://gpx.studio). Zoomed out, the route reads left to right as seven letters.

Or plot it offline with the solver (`--png` saves an image):

![Plotted route spelling SAFIRUN](route.png)

### Step 2: Read it in the terminal

The solver also renders the track as ASCII art, so no map or plotting library is needed:

```
###########    ###########    ###########    ###########    ###########    #         #    #         #
#              #         #    #                   #         #         #    #         #    ##        #
#              #         #    #                   #         #         #    #         #    ###       #
#              #         #    #                   #         #         #    #         #    # ##      #
#              #         #    #                   #         #         #    #         #    #  ##     #
#              #         #    #                   #         #         #    #         #    #   ##    #
###########    ###########    #########           #         ###########    #         #    #    #    #
          #    #         #    #                   #         ###            #         #    #    ##   #
          #    #         #    #                   #         # ###          #         #    #     ##  #
          #    #         #    #                   #         #   ##         #         #    #      #  #
          #    #         #    #                   #         #    ###       #         #    #       # #
          #    #         #    #                   #         #      ##      #         #    #       ###
          #    #         #    #                   #         #       ##     #         #    #        ##
###########    #         #    #              ###########    #        ##    ###########    #         #
```

### Getting the Flag

The route spells **SAFIRUN** ("Safi run"). The flag format asks for lowercase:

```bash
$ python3 solve.py
[*] 11 track segments, 167 points
...
[+] The route spells SAFIRUN -> Flag: sensei{safirun}
```

**Output:**

```
sensei{safirun}
```

---

## Full Solver Script

```python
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
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-359 — Exposure of Private Personal Information to an Unauthorized Actor`
- **Fix:** For a defender, the lesson is about exposure. Set fitness apps to private, use privacy zones around home and work, and strip GPX files before sharing them.
- **Takeaways:**
  - A GPX export gives exact locations with timestamps: here, where Amani was at 06:15 Nairobi time on a weekday.
  - When text tools find nothing, visualise the data. Shapes, plots and images can carry messages.
  - Real-world link: in 2018 Strava's global heatmap revealed the layout of military bases from soldiers' public runs.

---

## References

- [GPX 1.1 schema](https://www.topografix.com/GPX/1/1/): track, segment and point elements
- [gpx.studio](https://gpx.studio): free browser GPX viewer
- [Strava heatmap exposes military bases (The Guardian, 2018)](https://www.theguardian.com/world/2018/jan/28/fitness-tracking-app-gives-away-location-of-secret-us-army-bases)

---

> *"Amani didn't run 5 km. Amani wrote 7 letters."*
>
>       steve | CYBERSENSEI-EH
