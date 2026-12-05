#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Draw indexed Windows tray and application icons with 1-bit transparency."""

import struct
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "packaging" / "icons"
VGA = [
    (0, 0, 0),
    (128, 0, 0),
    (0, 128, 0),
    (128, 128, 0),
    (0, 0, 128),
    (128, 0, 128),
    (0, 128, 128),
    (192, 192, 192),
    (128, 128, 128),
    (255, 0, 0),
    (0, 255, 0),
    (255, 255, 0),
    (0, 0, 255),
    (255, 0, 255),
    (0, 255, 255),
    (255, 255, 255),
]


def draw(state, depth):
    pixels = [[None] * 16 for _ in range(16)]
    palette = VGA.copy()
    level = int(state[-1]) if state.startswith("signal") else 0

    def dot(x, y, low, high):
        rgb = high if depth == 8 else VGA[low]
        if rgb not in palette:
            palette.append(rgb)
        pixels[y][x] = palette.index(rgb)

    for bar in range(4):
        left, top = 1 + 3 * bar, 11 - 3 * bar
        for y in range(top, 15):
            for x in range(3):
                lit = bar < level
                shade = y - top
                if x == 1 and top < y < 14:
                    color = (72 - 3 * shade, 229 - 5 * shade, 90 - 3 * shade) if lit else (202 - 5 * shade,) * 3
                    dot(left + x, y, 10 if lit else 7, color)
                else:
                    bright = (115, 177, 123) if lit else (164, 170, 174)
                    dark = (35, 75, 43) if lit else (66, 72, 81)
                    dot(left + x, y, 0, bright if x == 0 or y == top else dark)
    if state == "idle":
        for i in range(6):
            for j in range(2):
                for x in (8 + i, 13 - i):
                    dot(x, 9 + i + j, 9, (239 - i * 6, 62 - i * 4, 56 - i * 3) if j == 0 else (109, 29, 28))
    elif state == "error":
        for y in range(8):
            for x in range(10 - y // 2, 11 + y // 2):
                dot(x, 7 + y, 11, (255, 236 - y * 8, 92 - y * 8))
        for y in (9, 10, 11, 13):
            dot(10, y, 0, (55, 39, 20))
    elif state == "busy":
        for y in (7, 8, 14, 15):
            for x in range(7, 15):
                dot(x, y, 0, (118, 89, 49) if y in (7, 14) else (69, 50, 37))
        for i in range(5):
            for x in (8 + min(i, 4 - i), 13 - min(i, 4 - i)):
                dot(x, 9 + i, 3, (196, 159 - i * 5, 76))
        for x in (10, 11):
            dot(x, 10, 11, (249, 218, 112))

    write_icon(OUT / f"{state}{'-256' if depth == 8 else ''}.ico", [(pixels, palette, depth)])


def icon_image(pixels, palette, depth):
    size = len(pixels)
    palette = palette + [(0, 0, 0)] * ((1 << depth) - len(palette))
    colors = b"".join(bytes((b, g, r, 0)) for r, g, b in palette)
    rows = [[index or 0 for index in row] for row in reversed(pixels)]
    if depth == 4:
        rows = [[(row[i] << 4) | row[i + 1] for i in range(0, size, 2)] for row in rows]
    xor = b"".join(bytes(row) for row in rows)
    mask = b"".join(
        struct.pack(">I", sum(1 << (31 - i) for i, v in enumerate(row) if v is None)) for row in reversed(pixels)
    )
    header = struct.pack("<IiiHHIIiiII", 40, size, 2 * size, 1, depth, 0, len(xor), 0, 0, len(palette), 0)
    return header + colors + xor + mask


def write_icon(path, images):
    directory = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    data = bytearray()
    for pixels, palette, depth in images:
        size = len(pixels)
        dib = icon_image(pixels, palette, depth)
        offset = 6 + 16 * len(images) + len(data)
        directory.extend(struct.pack("<BBBBHHII", size, size, (1 << depth) % 256, 0, 1, depth, len(dib), offset))
        data.extend(dib)
    path.write_bytes(directory + data)


def draw_antenna():
    # Radio waves and a mast. The window icon identifies the utility in every connection state.
    art = (
        "................",
        "..c..........c..",
        ".cb..c....c..bc.",
        ".cb.cb....bc.bc.",
        "cb..cb....bc..bc",
        "cb.cb..ww..bc.bc",
        "cb.cb.wcck.bc.bc",
        ".cb.cb.ck.bc.bc.",
        ".cb..c.sk.c..bc.",
        "..c....sk....c..",
        "......swsk......",
        "......skks......",
        ".....sw..sk.....",
        ".....swwssk.....",
        "....sk....sk....",
        "...sssssssssk...",
    )
    inks = {".": None, "c": 14, "b": 4, "s": 8, "k": 0, "w": 15}
    small = [[inks[pixel] for pixel in row] for row in art]
    large = [[pixel for pixel in row for _ in range(2)] for row in small for _ in range(2)]
    write_icon(OUT / "wireless.ico", [(small, VGA, 4), (large, VGA, 4)])


def draw_password_eye():
    art = (
        "................",
        "................",
        "................",
        ".....######.....",
        "...##wwwwww##...",
        "..#www####www#..",
        ".#www##ww##www#.",
        "#wwww##ww##wwww#",
        ".#www######www#.",
        "..#www####www#..",
        "...##wwwwww##...",
        ".....######.....",
        "................",
        "................",
        "................",
        "................",
    )
    inks = {".": None, "#": 0, "w": 15}
    pixels = [[inks[pixel] for pixel in row] for row in art]
    write_icon(OUT / "eye.ico", [(pixels, VGA, 4)])
    for i in range(2, 14):
        pixels[15 - i][i] = 0
        pixels[16 - i][i] = 15
    write_icon(OUT / "eye-off.ico", [(pixels, VGA, 4)])


if __name__ == "__main__":
    draw_antenna()
    draw_password_eye()
    for bits in (4, 8):
        for state in ("idle", "busy", "error", "signal1", "signal2", "signal3", "signal4"):
            draw(state, bits)
