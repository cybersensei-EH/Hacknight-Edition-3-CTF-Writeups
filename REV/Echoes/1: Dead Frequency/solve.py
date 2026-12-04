#!/usr/bin/env python3
"""Author-side solver for ECHOES: DEAD FREQUENCY.
Reverses the per-position resonance constraint for printable ASCII,
then the recovered candidate can be checked against the rolling-state verifier.
"""

resonance = [
    87, 61, 120, 39, 131, 71, 183, 60,
    118, 198, 155, 12, 125, 156, 100, 235,
    7, 48, 193, 159, 77, 15, 228, 255,
    193, 46, 109, 201, 207, 9, 174
]

def rol8(value: int, shift: int) -> int:
    value &= 0xff
    return ((value << shift) | (value >> (8 - shift))) & 0xff

result = []
for i, encoded in enumerate(resonance):
    expected = encoded ^ ((0xB2 + i * 31) & 0xff)
    matches = []

    for ch in range(32, 127):  # printable ASCII
        value = rol8(ch ^ ((0x39 + i * 11) & 0xff), (i % 7) + 1)
        value = (value + i * 23 + 0x51) & 0xff
        if value == expected:
            matches.append(ch)

    if len(matches) != 1:
        raise SystemExit(f"Position {i}: expected one printable match, got {matches}")
    result.append(matches[0])

flag = bytes(result).decode("ascii")
print(flag)
