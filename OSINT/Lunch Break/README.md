# Lunch Break

| Field              | Details                              |
|--------------------|--------------------------------------|
| **Category**       | `OSINT`                              |
| **Difficulty**     | `Medium`                             |
| **Points**         | `200 pts`                            |
| **Author**         | `steve`                             |
| **Flag**           | `sensei{REDACTED}`                   |

---

## Synopsis

Amani posted an office photo before a team lunch, and the player must work out where the team went. The photo's GPS tags are wrong and point into Lake Victoria. Two other EXIF fields are ROT13 text: one confirms the GPS is broken, and the other holds a geohash. Decoding the geohash lands on the Kenyatta International Convention Centre (KICC) in Nairobi, home of the city's best-known rooftop view.

---

## Skills Required

- Reading image metadata with `exiftool`
- Recognising simple letter-substitution ciphers
- Using a map with decimal coordinates

## Skills Learned

- Photos carry GPS, device and owner metadata
- Checking whether a result makes sense before accepting it (GPS in a lake)
- ROT13 keeps spaces, digits and punctuation, which makes it easy to recognise
- Geohash as a location format, and how to decode it

---

## Environment Setup

No instance is needed. The only file is `lunch_break.jpg`.

**Tools Used:**

| Tool | Purpose |
|------|---------|
| `exiftool` | Dump EXIF fields |
| `CyberChef / tr` | ROT13 decode |
| `Geohash decoder (CyberChef, movable-type.co.uk, or the solver)` | Geohash to latitude/longitude |
| `Google Maps` | Identify the place |

---

## Enumeration

### Initial Reconnaissance

The photo shows a desk, a laptop running a SafiPOS build and a sticky note. Nothing in the picture names a place, so the answer has to be in the file.

```bash
$ exiftool lunch_break.jpg
Make                : Google
Camera Model Name   : Pixel 7
Artist              : Amani Otieno
Image Description   : yhapu oernx, orfg ivrj va Anvebov. TCF vf npgvat hc ntnva...
User Comment        : trbunfu:xms0gizlh
Date/Time Original  : 2026:11:27 13:12:04
GPS Position        : 1 deg 0' 0.00" S, 33 deg 0' 0.00" E
```

### Analyzing Source / Challenge Files

**Dead end: the GPS.** The GPS fields are the obvious target. `-1.0, 33.0` in Google Maps lands in the middle of **Lake Victoria**. That's not a lunch spot, and the coordinates are suspiciously round (exactly 1° S, 33° E). The challenge text already warned that Amani's phone "has been playing up".

**Key observations so far:**

1. The GPS is a decoy: round numbers, in a lake
2. `Image Description` and `User Comment` are unreadable, but they keep spaces, commas, a colon, a digit and normal word lengths
3. Only the letters are changed, which points to a simple letter cipher such as ROT13

---

## Vulnerability Analysis

### Finding the Bug

The location leaks through EXIF text fields that the phone owner wrote, not through the GPS tags. ROT13 is not encryption: it has no key, and applying it twice gets the original back. The decoded comment contains a **geohash**, a compact base-32 encoding of a latitude/longitude pair.

```
Image Description : yhapu oernx, orfg ivrj va Anvebov. TCF vf npgvat hc ntnva...
                    ↑ ROT13: letters shifted by 13, spaces and punctuation untouched
User Comment      : trbunfu:xms0gizlh
                    ↑ ROT13 of "geohash:kzf0tvmyu"; the digit 0 is unchanged
```

**Root cause:** Location data published in image metadata, "protected" only by a keyless letter rotation.

---

## Exploitation

### Step 1: Decode the description

```bash
$ exiftool -s3 -ImageDescription lunch_break.jpg | tr 'A-Za-z' 'N-ZA-Mn-za-m'
lunch break, best view in Nairobi. GPS is acting up again...
```

This confirms that the GPS is wrong and that the cipher is ROT13. It also gives a clue to the place: the *best view in Nairobi*.

### Step 2: Decode the user comment

```bash
$ exiftool -s3 -UserComment lunch_break.jpg | tr 'A-Za-z' 'N-ZA-Mn-za-m'
geohash:kzf0tvmyu
```

### Step 3: Decode the geohash

A geohash interleaves longitude and latitude bits, five bits per character. Each character narrows the box, so nine characters give roughly ±2.4 m precision. Decoding `kzf0tvmyu` (CyberChef, an online decoder, or the solver below):

```
Latitude  : -1.28834
Longitude : 36.82328
```

### Getting the Flag

`-1.28834, 36.82328` in Google Maps lands on the **Kenyatta International Convention Centre (KICC)** in Nairobi's CBD. Its rooftop helipad viewing deck is one of the best-known views of the city, which matches "best view in town".

```bash
$ python3 solve.py
[*] GPS (decoy)     : 1 deg 0' 0.00" S, 33 deg 0' 0.00" E
[*] Description     : lunch break, best view in Nairobi. GPS is acting up again...
[*] User comment    : geohash:kzf0tvmyu
[*] Geohash kzf0tvmyu -> -1.28834, 36.82328
[*] Map it: https://www.google.com/maps?q=-1.28834,36.82328
[+] Flag: sensei{kicc}   (Kenyatta International Convention Centre)
```

**Output:**

```
sensei{kicc}
```

Also accepted: `sensei{kenyatta_international_convention_centre}` and `sensei{kenyatta_international_convention_center}`.

---

## Full Solver Script

```python
#!/usr/bin/env python3
"""
Challenge : Lunch Break
Event     : CYBERSENSEI-EH Hacknight 3.0
Category  : OSINT
Author    : @steve

Reads the EXIF text fields, ROT13-decodes them, decodes the geohash and
prints the coordinates. Needs `exiftool`. Geohash decoding is done here in
plain Python so no extra packages are needed.

Usage: python3 solve.py [path/to/lunch_break.jpg]
"""

import codecs
import subprocess
import sys

JPG = sys.argv[1] if len(sys.argv) > 1 else "../dist/lunch_break.jpg"
BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"   # geohash alphabet (no a, i, l, o)


def exif(tag):
    return subprocess.run(["exiftool", "-s3", f"-{tag}", JPG],
                          capture_output=True, text=True, check=True).stdout.strip()


def geohash_decode(gh):
    """Each character adds 5 bits; bits alternate longitude, latitude, ..."""
    lat, lon = [-90.0, 90.0], [-180.0, 180.0]
    even = True
    for ch in gh:
        val = BASE32.index(ch)
        for shift in range(4, -1, -1):
            rng = lon if even else lat
            mid = (rng[0] + rng[1]) / 2
            if (val >> shift) & 1:
                rng[0] = mid
            else:
                rng[1] = mid
            even = not even
    return (lat[0] + lat[1]) / 2, (lon[0] + lon[1]) / 2


def solve():
    print(f"[*] GPS (decoy)     : {exif('GPSPosition')}")

    desc = codecs.decode(exif("ImageDescription"), "rot13")
    print(f"[*] Description     : {desc}")

    comment = codecs.decode(exif("UserComment"), "rot13")      # 'geohash:kzf0tvmyu'
    print(f"[*] User comment    : {comment}")

    gh = comment.split(":", 1)[1]
    lat, lon = geohash_decode(gh)
    print(f"[*] Geohash {gh} -> {lat:.5f}, {lon:.5f}")
    print(f"[*] Map it: https://www.google.com/maps?q={lat:.5f},{lon:.5f}")
    print("[+] Flag: sensei{kicc}   (Kenyatta International Convention Centre)")


if __name__ == "__main__":
    solve()
```

---

## Mitigation / Lessons Learned

- **Vulnerability:** `CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor` (location in photo metadata)
- **Fix:** Strip EXIF before posting (`exiftool -all= photo.jpg`, or turn off the camera's location setting). Don't treat ROT13 or any other keyless encoding as protection.
- **Takeaways:**
  - Phones save GPS, device model, time and sometimes the owner's name in every photo.
  - Don't trust the first answer. Check whether it makes sense (a lunch spot in a lake doesn't).
  - Text that keeps its spaces, digits and punctuation but has scrambled letters is usually ROT13 or another letter shift.
  - Decimal degrees, DMS, geohash and Plus Codes all describe locations. Recognising them helps when a location is hidden in an unusual form.

---

## References

- [ExifTool documentation](https://exiftool.org/): reading and stripping metadata
- [Geohash (Wikipedia)](https://en.wikipedia.org/wiki/Geohash): how the encoding works
- [CyberChef](https://gchq.github.io/CyberChef/): ROT13 and geohash recipes

---

> *"The GPS lied. The metadata didn't."*
>
> steve | CYBERSENSEI-EH
