#!/usr/bin/env python3
"""Draws site/static/assets/dither.png, the texture behind the landing
page's hero: an ordered dither (Bayer 8x8) of soft diagonal bands that
thin out towards the middle, where the text is, and towards the bottom.

It is a 1-bit PNG whose set cells are opaque and the rest transparent:
site/static/style.css uses it as a mask, so the texture takes the
theme's colour, and repeats it sideways on a wider window (the bands
cross the width a whole number of times, so the edges meet). Each cell
is CELL pixels, of which DOT are drawn. The same bytes on every run.

    scripts/site/dither.py
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

CELL = 6
DOT = 4
COLUMNS = 320
ROWS = 120


def bayer(order: int) -> list[list[int]]:
    """The Bayer matrix of side 2**order, its thresholds 0..4**order - 1."""
    matrix = [[0]]
    for _ in range(order):
        size = len(matrix)
        matrix = [
            [4 * matrix[y % size][x % size] + ((0, 2), (3, 1))[y // size][x // size] for x in range(2 * size)]
            for y in range(2 * size)
        ]
    return matrix


def density(u: float, v: float) -> float:
    """How much of the texture is set at (u, v), each from 0 to 1."""
    wide = 0.5 + 0.5 * math.cos(2 * math.pi * (2 * u + 1.1 * v + 0.08))
    fine = 0.5 + 0.5 * math.cos(2 * math.pi * (u - 1.9 * v + 0.3))
    aside = 1 - math.exp(-(((u - 0.5) / 0.24) ** 2))
    above = (1 - v) ** 1.1
    return 1.7 * wide**1.6 * (0.4 + 0.6 * fine) * (0.06 + 0.94 * aside) * above


def chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def main() -> None:
    thresholds = bayer(3)
    width, height = COLUMNS * CELL, ROWS * CELL
    margin = (CELL - DOT) // 2
    blank = bytes(1 + width // 8)
    rows = bytearray()
    for y in range(ROWS):
        bits = 0
        for x in range(COLUMNS):
            cell = density((x + 0.5) / COLUMNS, (y + 0.5) / ROWS) > (thresholds[y % 8][x % 8] + 0.5) / 64
            dot = ((1 << DOT) - 1) << (CELL - DOT - margin) if cell else 0
            bits = bits << CELL | dot
        row = b"\0" + bits.to_bytes(width // 8, "big")
        rows += blank * margin + row * DOT + blank * (CELL - DOT - margin)
    png = (
        b"\x89PNG\r\n\x1a\n"
        # One bit a pixel, indexed: 0 is transparent, 1 opaque black.
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 1, 3, 0, 0, 0))
        + chunk(b"PLTE", bytes(6))
        + chunk(b"tRNS", b"\x00\xff")
        + chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + chunk(b"IEND", b"")
    )
    out = Path(__file__).resolve().parents[2] / "site/static/assets/dither.png"
    out.write_bytes(png)
    print(f"{out}: {width}x{height}, {len(png)} bytes")


if __name__ == "__main__":
    main()
