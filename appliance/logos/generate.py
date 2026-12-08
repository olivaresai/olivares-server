#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""Generate or verify the Olivares AI Server branding assets in appliance/logos/assets/.

Draws the canonical 4-row Ledger O mark (second row orange #f08000, never the retired 3-row cut)
from web/src/components/layout/brand.tsx and the outlined Geist SemiBold wordmark from
web/src/components/layout/wordmark-path.ts using the Python standard library alone so the build
and check gates need no external image-rendering libraries.

Usage:
  python3 appliance/logos/generate.py --write   # regenerate appliance/logos/assets/
  python3 appliance/logos/generate.py --check   # verify every asset matches byte for byte
"""
import argparse
import math
from pathlib import Path
import re
import struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ASSETS = HERE / "assets"

# Canonical 4-row Ledger O (brandv4, 2026-06-10) — mirrored and verified against web/src/components/layout/brand.tsx.
MARK_VIEW_BOX = "3.5 2 28 28"
CANONICAL_ARC = "M16 5.5A10.5 10.5 0 0 1 16 26.5"
CANONICAL_ROWS = (
    ("M8.4 10.5H13.2", 8.4, 13.2, 10.5, 2.6, False),
    ("M8.4 14.5H15.4", 8.4, 15.4, 14.5, 3.1, True),
    ("M8.4 18.5H15", 8.4, 15.0, 18.5, 2.6, False),
    ("M8.4 22.5H13.4", 8.4, 13.4, 22.5, 2.6, False),
)

# Brand palette from brand.manifest.json.
HEX_ORANGE = "#f08000"
HEX_DARK_CANVAS = "#28282b"
HEX_LIGHT_INK = "#fafaf9"
HEX_DARK_INK = "#28282b"

RGBA_ORANGE = (240, 128, 0, 255)
RGBA_DARK_CANVAS = (40, 40, 43, 255)
RGBA_LIGHT_INK = (250, 250, 249, 255)
RGBA_DARK_INK = (40, 40, 43, 255)
RGBA_MUTED_LIGHT = (205, 200, 194, 255)
RGBA_MUTED_DARK = (74, 69, 64, 255)

# Outlined Geist SemiBold "Olivares AI" wordmark — verified against web/src/components/layout/wordmark-path.ts.
WORDMARK_VIEW_BOX = "5.16 -87.12 592.44 89.04"
WORDMARK_PATH = (
    "M45.72 1.92L45.72 1.92Q33.12 1.92 24-3.42Q14.88-8.76 10.02-18.72Q5.16-28.68 5.16-42.48L5.16-42.48"
    "Q5.16-56.28 10.02-66.30Q14.88-76.32 24-81.72Q33.12-87.12 45.72-87.12L45.72-87.12Q58.56-87.12 67.62-81.72"
    "Q76.68-76.32 81.54-66.30Q86.40-56.28 86.40-42.48L86.40-42.48Q86.40-28.68 81.54-18.72Q76.68-8.76 67.62-3.42"
    "Q58.56 1.92 45.72 1.92ZM45.72-11.64L45.72-11.64Q53.52-11.64 58.98-15.30Q64.44-18.96 67.38-25.86"
    "Q70.32-32.76 70.32-42.48L70.32-42.48Q70.32-52.20 67.38-59.16Q64.44-66.12 58.98-69.84Q53.52-73.56 45.72-73.56"
    "L45.72-73.56Q38.16-73.56 32.64-69.84Q27.12-66.12 24.18-59.16Q21.24-52.20 21.24-42.48L21.24-42.48"
    "Q21.24-32.76 24.18-25.86Q27.12-18.96 32.64-15.30Q38.16-11.64 45.72-11.64ZM123.60 0L114.12 0Q107.16 0 102.96-3.60"
    "Q98.76-7.20 98.76-15.12L98.76-15.12L98.76-85.20L114.12-85.20L114.12-16.68Q114.12-14.28 115.38-13.08"
    "Q116.64-11.88 118.92-11.88L118.92-11.88L123.60-11.88L123.60 0ZM147.60 0L132.24 0L132.24-64.08L147.60-64.08"
    "L147.60 0ZM147.96-72.60L132-72.60L132-86.28L147.96-86.28L147.96-72.60ZM197.88 0L179.64 0L156.24-64.08"
    "L172.44-64.08L188.76-15.48L205.08-64.08L221.28-64.08L197.88 0ZM246.36 1.44L246.36 1.44Q236.28 1.44 230.16-3.18"
    "Q224.04-7.80 224.04-16.08Q224.04-24.36 229.20-29.04Q234.36-33.72 244.92-35.76L244.92-35.76L266.16-39.96"
    "Q266.16-46.80 263.04-50.22Q259.92-53.64 253.80-53.64L253.80-53.64Q248.28-53.64 245.10-51.06Q241.92-48.48 240.72-43.68"
    "L240.72-43.68L225.12-44.40Q227.04-54.60 234.48-60.06Q241.92-65.52 253.80-65.52L253.80-65.52Q267.48-65.52 274.50-58.62"
    "Q281.52-51.72 281.52-38.88L281.52-38.88L281.52-15.60Q281.52-13.08 282.42-12.12Q283.32-11.16 285.12-11.16"
    "L285.12-11.16L287.16-11.16L287.16 0Q286.44 0.24 284.82 0.36Q283.20 0.48 281.52 0.48L281.52 0.48Q277.56 0.48 274.44-0.78"
    "Q271.32-2.04 269.64-5.28L269.64-5.28Q268.68-7.08 268.20-9.84L268.20-9.84Q267.12-7.56 265.20-5.52L265.20-5.52"
    "Q261.96-2.16 257.16-0.36Q252.36 1.44 246.36 1.44ZM249.48-9.72L249.48-9.72Q254.64-9.72 258.36-11.76"
    "Q262.08-13.80 264.12-17.40Q266.16-21 266.16-25.92L266.16-25.92L266.16-29.52L249.60-26.16Q244.44-25.08 242.22-22.98"
    "Q240-20.88 240-17.52L240-17.52Q240-13.80 242.46-11.76Q244.92-9.72 249.48-9.72ZM311.28 0L295.92 0L295.92-64.08"
    "L310.32-64.08L310.68-51.84Q312.24-57.12 315.12-60L315.12-60Q319.08-64.08 326.04-64.08L326.04-64.08L331.92-64.08"
    "L331.92-50.88L325.92-50.88Q321-50.88 317.76-49.44Q314.52-48 312.90-44.94Q311.28-41.88 311.28-36.96L311.28-36.96"
    "L311.28 0ZM366.72 1.44L366.72 1.44Q357.12 1.44 350.04-2.70Q342.96-6.84 339.12-14.40Q335.28-21.96 335.28-32.04"
    "L335.28-32.04Q335.28-42.12 339.12-49.62Q342.96-57.12 349.98-61.32Q357.00-65.52 366.36-65.52L366.36-65.52"
    "Q375.48-65.52 382.38-61.44Q389.28-57.36 393.00-49.68Q396.72-42 396.72-31.20L396.72-31.20L396.72-27.72L351.24-27.72"
    "Q351.72-19.32 355.86-15.06Q360.00-10.80 366.84-10.80L366.84-10.80Q372.00-10.80 375.42-13.14Q378.84-15.48 380.16-19.68"
    "L380.16-19.68L395.88-18.72Q393.24-9.36 385.50-3.96Q377.76 1.44 366.72 1.44ZM351.24-38.04L351.24-38.04L380.88-38.04"
    "Q380.40-45.84 376.44-49.62Q372.48-53.40 366.36-53.40L366.36-53.40Q360.24-53.40 356.22-49.44Q352.20-45.48 351.24-38.04"
    "ZM433.56 1.44L433.56 1.44Q423.84 1.44 417.42-1.32Q411.00-4.08 407.64-9Q404.28-13.92 403.80-20.16L403.80-20.16"
    "L419.52-20.88Q420.36-15.84 423.60-13.08Q426.84-10.32 433.68-10.32L433.68-10.32Q439.08-10.32 441.90-12.06"
    "Q444.72-13.80 444.72-17.52L444.72-17.52Q444.72-19.68 443.70-21.12Q442.68-22.56 439.74-23.64Q436.80-24.72 431.16-25.80"
    "L431.16-25.80Q421.44-27.48 415.92-29.94Q410.40-32.40 408.18-36.12Q405.96-39.84 405.96-45.36L405.96-45.36"
    "Q405.96-54.36 412.86-59.94Q419.76-65.52 433.08-65.52L433.08-65.52Q442.32-65.52 448.26-62.58Q454.20-59.64 457.26-54.78"
    "Q460.32-49.92 460.80-43.92L460.80-43.92L445.20-43.20Q445.08-46.20 443.76-48.60Q442.44-51 439.80-52.38"
    "Q437.16-53.76 432.84-53.76L432.84-53.76Q427.44-53.76 424.62-51.60Q421.80-49.44 421.80-45.84L421.80-45.84"
    "Q421.80-43.32 422.94-41.64Q424.08-39.96 426.84-38.94Q429.60-37.92 434.40-37.08L434.40-37.08Q444.24-35.64 450.00-33.12"
    "Q455.76-30.60 458.22-26.82Q460.68-23.04 460.68-17.76L460.68-17.76Q460.68-8.52 453.30-3.54Q445.92 1.44 433.56 1.44"
    "ZM510 0L493.68 0L524.40-85.20L543.48-85.20L574.20 0L557.88 0L550.80-20.16L517.08-20.16L510 0ZM534-69.48L521.64-33.48"
    "L546.24-33.48L534-69.48ZM597.60 0L582 0L582-85.20L597.60-85.20L597.60 0Z"
)

# Clean geometric stroke paths for "SERVER" (normalized to a 0..10 height box, advance widths in units).
SERVER_GLYPHS = {
    "S": (6.6, [
        [(6.0, 1.5), (5.0, 0.5), (1.8, 0.5), (0.7, 1.6), (0.7, 3.6), (1.8, 4.7), (4.8, 5.2), (6.0, 6.4), (6.0, 8.4), (4.8, 9.5), (1.6, 9.5), (0.5, 8.4)],
    ]),
    "E": (6.2, [
        [(5.6, 0.6), (0.8, 0.6), (0.8, 9.4), (5.6, 9.4)],
        [(0.8, 5.0), (4.8, 5.0)],
    ]),
    "R": (6.6, [
        [(0.8, 9.4), (0.8, 0.6), (4.4, 0.6), (5.8, 1.8), (5.8, 4.0), (4.4, 5.2), (0.8, 5.2)],
        [(3.6, 5.2), (5.9, 9.4)],
    ]),
    "V": (6.8, [
        [(0.6, 0.6), (3.4, 9.4), (6.2, 0.6)],
    ]),
}


def verify_source_parity():
    """When run in the product repository (which carries web/ and brand.manifest.json), verify exact parity."""
    brand_tsx = ROOT / "web/src/components/layout/brand.tsx"
    if brand_tsx.is_file():
        text = brand_tsx.read_text()
        if CANONICAL_ARC not in text:
            raise ValueError("canonical arc differs from web/src/components/layout/brand.tsx")
        for path_d, *_ in CANONICAL_ROWS:
            if path_d not in text:
                raise ValueError(f"canonical row {path_d!r} missing from web/src/components/layout/brand.tsx")
    wordmark_ts = ROOT / "web/src/components/layout/wordmark-path.ts"
    if wordmark_ts.is_file():
        text = wordmark_ts.read_text()
        if WORDMARK_VIEW_BOX not in text or WORDMARK_PATH not in text:
            raise ValueError("wordmark path differs from web/src/components/layout/wordmark-path.ts")
    manifest = ROOT / "packaging" / "brand" / "brand.manifest.json"
    if manifest.is_file():
        text = manifest.read_text().lower()
        for token in (HEX_ORANGE, HEX_DARK_CANVAS, HEX_LIGHT_INK):
            if token not in text:
                raise ValueError(f"brand color {token} missing from brand.manifest.json")


def png_chunk(ctype, payload):
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def encode_rgba_png(width, height, buf):
    """Encode an RGBA bytearray (width * height * 4) as a deterministic PNG."""
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(buf[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 9)
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")


def encode_ico(png_blobs):
    """Wrap one or more RGBA PNG blobs (16x16, 32x32) in a standard ICO container."""
    count = len(png_blobs)
    header = struct.pack("<HHH", 0, 1, count)
    entries = bytearray()
    offset = 6 + 16 * count
    for size, blob in png_blobs:
        dim = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset))
        offset += len(blob)
    return header + bytes(entries) + b"".join(blob for _, blob in png_blobs)


def blend_pixel(buf, width, x, y, rgba, alpha_scale):
    if alpha_scale <= 0.0:
        return
    sa = (rgba[3] / 255.0) * min(1.0, alpha_scale)
    idx = (y * width + x) * 4
    da = buf[idx + 3] / 255.0
    oa = sa + da * (1.0 - sa)
    if oa <= 0.0:
        return
    inv = 1.0 / oa
    for c in range(3):
        val = (rgba[c] * sa + buf[idx + c] * da * (1.0 - sa)) * inv
        buf[idx + c] = max(0, min(255, int(round(val))))
    buf[idx + 3] = max(0, min(255, int(round(oa * 255.0))))


def dist_segment(px, py, x1, y1, x2, y2):
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 == 0.0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def dist_right_semicircle(px, py, cx=16.0, cy=16.0, radius=10.5):
    if px >= cx:
        return abs(math.hypot(px - cx, py - cy) - radius)
    return min(math.hypot(px - cx, py - (cy - radius)), math.hypot(px - cx, py - (cy + radius)))


def draw_ledger_o(buf, width, height, box_x, box_y, box_size, ink_rgba):
    """Render the exact 4-row Ledger O mark into buf at (box_x, box_y, box_size) with 4x4 supersampling."""
    scale = 28.0 / box_size
    x0 = max(0, int(math.floor(box_x)))
    y0 = max(0, int(math.floor(box_y)))
    x1 = min(width, int(math.ceil(box_x + box_size)))
    y1 = min(height, int(math.ceil(box_y + box_size)))
    offsets = (0.125, 0.375, 0.625, 0.875)
    for py in range(y0, y1):
        for px in range(x0, x1):
            ink_hits = 0
            orange_hits = 0
            for sy in offsets:
                vy = 2.0 + (py + sy - box_y) * scale
                for sx in offsets:
                    vx = 3.5 + (px + sx - box_x) * scale
                    if dist_right_semicircle(vx, vy) <= 1.5:
                        ink_hits += 1
                        continue
                    for _, rx1, rx2, ry, sw, is_orange in CANONICAL_ROWS:
                        if abs(vy - ry) <= sw * 0.5 + 0.1 and dist_segment(vx, vy, rx1, ry, rx2, ry) <= sw * 0.5:
                            if is_orange:
                                orange_hits += 1
                            else:
                                ink_hits += 1
                            break
            if ink_hits:
                blend_pixel(buf, width, px, py, ink_rgba, ink_hits / 16.0)
            if orange_hits:
                blend_pixel(buf, width, px, py, RGBA_ORANGE, orange_hits / 16.0)


def parse_wordmark_polygons(path_d):
    """Flatten M/L/Q/Z SVG path commands into closed polygon contours."""
    tokens = re.findall(r"[MLQZ]|-?\d+(?:\.\d+)?", path_d)
    contours = []
    cur = []
    cx = cy = sx = sy = 0.0
    i = 0
    cmd = None
    while i < len(tokens):
        tok = tokens[i]
        if tok in "MLQZ":
            cmd = tok
            i += 1
            if cmd == "Z":
                if cur:
                    if cur[-1] != (sx, sy):
                        cur.append((sx, sy))
                    contours.append(cur)
                    cur = []
                cx, cy = sx, sy
            continue
        if cmd in ("M", "L"):
            nx, ny = float(tokens[i]), float(tokens[i + 1])
            i += 2
            if cmd == "M":
                if cur:
                    contours.append(cur)
                cur = [(nx, ny)]
                sx, sy = nx, ny
                cmd = "L"
            else:
                if not cur or cur[-1] != (nx, ny):
                    cur.append((nx, ny))
            cx, cy = nx, ny
        elif cmd == "Q":
            qx, qy, nx, ny = float(tokens[i]), float(tokens[i + 1]), float(tokens[i + 2]), float(tokens[i + 3])
            i += 4
            steps = 6
            for s in range(1, steps + 1):
                t = s / steps
                mt = 1.0 - t
                px = mt * mt * cx + 2.0 * mt * t * qx + t * t * nx
                py = mt * mt * cy + 2.0 * mt * t * qy + t * t * ny
                cur.append((px, py))
            cx, cy = nx, ny
        else:
            raise ValueError(f"unexpected path token {tok!r} in state {cmd!r}")
    if cur:
        contours.append(cur)
    return contours


WORDMARK_CONTOURS = parse_wordmark_polygons(WORDMARK_PATH)


def draw_wordmark(buf, width, height, origin_x, origin_y, target_h, ink_rgba):
    """Scanline-rasterize the outlined Geist SemiBold 'Olivares AI' wordmark with 2x2 supersampling."""
    scale = target_h / 89.04
    edges = []
    min_y, max_y = height, 0
    for contour in WORDMARK_CONTOURS:
        n = len(contour)
        for idx in range(n):
            x1, y1 = contour[idx]
            x2, y2 = contour[(idx + 1) % n]
            px1 = origin_x + (x1 - 5.16) * scale
            py1 = origin_y + (y1 + 87.12) * scale
            px2 = origin_x + (x2 - 5.16) * scale
            py2 = origin_y + (y2 + 87.12) * scale
            if py1 == py2:
                continue
            if py1 > py2:
                px1, py1, px2, py2 = px2, py2, px1, py1
            edges.append((py1, py2, px1, (px2 - px1) / (py2 - py1)))
            min_y = min(min_y, int(math.floor(py1)))
            max_y = max(max_y, int(math.ceil(py2)))
    min_y = max(0, min_y)
    max_y = min(height - 1, max_y)
    sub_y = (0.25, 0.75)
    sub_x = (0.25, 0.75)
    for py in range(min_y, max_y + 1):
        row_hits = {}
        for sy in sub_y:
            y = py + sy
            xs = [x0 + (y - y0) * slope for y0, y1, x0, slope in edges if y0 <= y < y1]
            if len(xs) < 2:
                continue
            xs.sort()
            for j in range(0, len(xs) - 1, 2):
                xa, xb = xs[j], xs[j + 1]
                ix0 = max(0, int(math.floor(xa)))
                ix1 = min(width - 1, int(math.ceil(xb)))
                for px in range(ix0, ix1 + 1):
                    c = 0
                    for sx in sub_x:
                        if xa <= px + sx < xb:
                            c += 1
                    if c:
                        row_hits[px] = row_hits.get(px, 0) + c
        for px, hits in row_hits.items():
            blend_pixel(buf, width, px, py, ink_rgba, hits / 4.0)


def draw_server_label(buf, width, height, origin_x, origin_y, glyph_h, rgba):
    """Draw geometric vector 'SERVER' subtitle below or beside the wordmark."""
    scale = glyph_h / 10.0
    half_stroke = max(0.65, scale * 0.75)
    tracking = 2.6
    cursor = 0.0
    segs = []
    for ch in "SERVER":
        adv, strokes = SERVER_GLYPHS[ch]
        for poly in strokes:
            for i in range(len(poly) - 1):
                x1, y1 = poly[i]
                x2, y2 = poly[i + 1]
                segs.append((
                    origin_x + (cursor + x1) * scale,
                    origin_y + y1 * scale,
                    origin_x + (cursor + x2) * scale,
                    origin_y + y2 * scale,
                ))
        cursor += adv + tracking
    if not segs:
        return
    min_x = max(0, int(math.floor(min(min(s[0], s[2]) for s in segs) - half_stroke - 1)))
    max_x = min(width - 1, int(math.ceil(max(max(s[0], s[2]) for s in segs) + half_stroke + 1)))
    min_y = max(0, int(math.floor(min(min(s[1], s[3]) for s in segs) - half_stroke - 1)))
    max_y = min(height - 1, int(math.ceil(max(max(s[1], s[3]) for s in segs) + half_stroke + 1)))
    offsets = (0.25, 0.75)
    for py in range(min_y, max_y + 1):
        for px in range(min_x, max_x + 1):
            hits = 0
            for sy in offsets:
                y = py + sy
                for sx in offsets:
                    x = px + sx
                    for x1, y1, x2, y2 in segs:
                        if dist_segment(x, y, x1, y1, x2, y2) <= half_stroke:
                            hits += 1
                            break
            if hits:
                blend_pixel(buf, width, px, py, rgba, hits / 4.0)


def make_canvas(width, height, bg=None):
    buf = bytearray(width * height * 4)
    if bg is not None:
        r, g, b, a = bg
        row = bytes((r, g, b, a)) * width
        for y in range(height):
            buf[y * width * 4:(y + 1) * width * 4] = row
    return buf


def render_icon(size, ink_rgba=RGBA_DARK_INK):
    buf = make_canvas(size, size)
    draw_ledger_o(buf, size, size, 0.0, 0.0, float(size), ink_rgba)
    return encode_rgba_png(size, size, buf)


def render_lockup(width, height, ink_rgba, muted_rgba, bg=None):
    buf = make_canvas(width, height, bg=bg)
    pad = max(4.0, height * 0.14)
    mark_size = height - 2.0 * pad
    draw_ledger_o(buf, width, height, pad, pad, mark_size, ink_rgba)
    wm_x = pad + mark_size + pad * 0.85
    wm_h = mark_size * 0.48
    wm_y = pad + mark_size * 0.08
    draw_wordmark(buf, width, height, wm_x, wm_y, wm_h, ink_rgba)
    srv_h = max(7.0, mark_size * 0.24)
    srv_y = wm_y + wm_h + max(3.0, mark_size * 0.14)
    draw_server_label(buf, width, height, wm_x, srv_y, srv_h, muted_rgba)
    return encode_rgba_png(width, height, buf)


def render_sidebar_bg():
    width, height = 240, 800
    buf = make_canvas(width, height, bg=RGBA_DARK_CANVAS)
    # Subtle 2px brand orange right edge hairline.
    for y in range(height):
        for x in range(width - 2, width):
            idx = (y * width + x) * 4
            buf[idx:idx + 4] = bytes(RGBA_ORANGE)
    return encode_rgba_png(width, height, buf)


def render_topbar_bg():
    width, height = 1024, 72
    buf = make_canvas(width, height, bg=RGBA_DARK_CANVAS)
    # 2px brand orange bottom hairline.
    for y in range(height - 2, height):
        for x in range(width):
            idx = (y * width + x) * 4
            buf[idx:idx + 4] = bytes(RGBA_ORANGE)
    return encode_rgba_png(width, height, buf)


def render_syslinux_splash():
    width, height = 640, 480
    buf = make_canvas(width, height, bg=RGBA_DARK_CANVAS)
    # Top 3px brand accent bar.
    for y in range(3):
        for x in range(width):
            idx = (y * width + x) * 4
            buf[idx:idx + 4] = bytes(RGBA_ORANGE)
    # Centered lockup.
    mark_size = 76.0
    wm_h = 36.0
    wm_w = wm_h * (592.44 / 89.04)
    gap = 18.0
    total_w = mark_size + gap + wm_w
    start_x = (width - total_w) * 0.5
    start_y = (height - mark_size) * 0.46
    draw_ledger_o(buf, width, height, start_x, start_y, mark_size, RGBA_LIGHT_INK)
    wm_x = start_x + mark_size + gap
    draw_wordmark(buf, width, height, wm_x, start_y + 8.0, wm_h, RGBA_LIGHT_INK)
    draw_server_label(buf, width, height, wm_x, start_y + 8.0 + wm_h + 12.0, 14.0, RGBA_MUTED_LIGHT)
    return encode_rgba_png(width, height, buf)


def make_mark_svg(ink_hex, variant_comment):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{MARK_VIEW_BOX}" fill="none" role="img" aria-label="Olivares AI Server">\n'
        "<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->\n"
        "<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n"
        f"<!-- 4-row Ledger O mark (brandv4) — {variant_comment} -->\n"
        f'<path d="{CANONICAL_ARC}" stroke="{ink_hex}" stroke-width="3" stroke-linecap="round"/>\n'
        f'<path d="{CANONICAL_ROWS[0][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        f'<path d="{CANONICAL_ROWS[1][0]}" stroke="{HEX_ORANGE}" stroke-width="3.1" stroke-linecap="round"/>\n'
        f'<path d="{CANONICAL_ROWS[2][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        f'<path d="{CANONICAL_ROWS[3][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        "</svg>\n"
    ).encode("utf-8")


def make_logo_svg(ink_hex, muted_hex, variant_comment):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 64" fill="none" role="img" aria-label="Olivares AI Server">\n'
        "<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->\n"
        "<!-- SPDX-License-Identifier: AGPL-3.0-only -->\n"
        f"<!-- Olivares AI Server 4-row Ledger O lockup — {variant_comment} -->\n"
        '<g transform="translate(8 8) scale(1.7143) translate(-3.5 -2)">\n'
        f'  <path d="{CANONICAL_ARC}" stroke="{ink_hex}" stroke-width="3" stroke-linecap="round"/>\n'
        f'  <path d="{CANONICAL_ROWS[0][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        f'  <path d="{CANONICAL_ROWS[1][0]}" stroke="{HEX_ORANGE}" stroke-width="3.1" stroke-linecap="round"/>\n'
        f'  <path d="{CANONICAL_ROWS[2][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        f'  <path d="{CANONICAL_ROWS[3][0]}" stroke="{ink_hex}" stroke-width="2.6" stroke-linecap="round"/>\n'
        "</g>\n"
        '<g transform="translate(68 35) scale(0.27)">\n'
        f'  <path d="{WORDMARK_PATH}" fill="{ink_hex}"/>\n'
        "</g>\n"
        f'<text x="69" y="51" fill="{muted_hex}" font-family="sans-serif" font-size="10.5" font-weight="600" letter-spacing="2.4">SERVER</text>\n'
        "</svg>\n"
    ).encode("utf-8")


REDHAT_CSS = """\
/* SPDX-FileCopyrightText: 2026 Olivares AI */
/* SPDX-License-Identifier: AGPL-3.0-only */
/* Anaconda graphical installer stylesheet for Olivares AI Server. */

@define-color olivares_bg #28282b;
@define-color olivares_fg #fafaf9;
@define-color olivares_accent #f08000;

.logo-sidebar {
    background-image: url('/usr/share/anaconda/pixmaps/sidebar-bg.png');
    background-color: @olivares_bg;
    background-repeat: no-repeat;
    background-size: cover;
}

.logo {
    background-image: url('/usr/share/anaconda/pixmaps/sidebar-logo.png');
    background-position: 50% 24px;
    background-repeat: no-repeat;
    background-color: transparent;
}

.product-logo {
    background-image: url('/usr/share/anaconda/pixmaps/sidebar-logo.png');
    background-position: center;
    background-repeat: no-repeat;
}

AnacondaSpokeWindow #nav-box {
    background-image: url('/usr/share/anaconda/pixmaps/topbar-bg.png');
    background-color: @olivares_bg;
    background-repeat: repeat-x;
    color: @olivares_fg;
}

AnacondaHubWindow #nav-box {
    background-image: url('/usr/share/anaconda/pixmaps/topbar-bg.png');
    background-color: @olivares_bg;
    background-repeat: repeat-x;
    color: @olivares_fg;
}
""".encode("utf-8")


ATTRIBUTION_TXT = """\
Olivares AI Server — system branding and attribution
====================================================

Olivares AI Server is distributed by Olivares AI (https://olivares.ai),
based on AlmaLinux.

Upstream notices and trademark compliance:
- AlmaLinux OS Foundation's End User License Agreement remains installed at
  /usr/share/almalinux-release/EULA.
- Upstream AlmaLinux release and package license notices remain under
  /usr/share/licenses/.
- /etc/os-release preserves ID="almalinux" and ID_LIKE for operating-system
  compatibility while setting VARIANT="Olivares AI Server" and VARIANT_ID.
""".encode("utf-8")


def generate_all():
    verify_source_parity()
    outputs = {}
    # Canonical 4-row Ledger O SVGs.
    outputs["olivares-mark-dark.svg"] = make_mark_svg(HEX_LIGHT_INK, "light ink for dark backgrounds")
    outputs["olivares-mark-light.svg"] = make_mark_svg(HEX_DARK_INK, "dark ink for light backgrounds")
    outputs["olivares-logo-dark.svg"] = make_logo_svg(HEX_LIGHT_INK, "#cdc8c2", "light ink for dark backgrounds")
    outputs["olivares-logo-light.svg"] = make_logo_svg(HEX_DARK_INK, "#4a4540", "dark ink for light backgrounds")

    # Hicolor / bootloader / sprite square icons (4-row Ledger O).
    for size in (16, 22, 24, 32, 36, 48, 96, 128, 256):
        outputs[f"icon-{size}.png"] = render_icon(size, ink_rgba=RGBA_DARK_INK)
    outputs["fedora-logo.ico"] = encode_ico([(16, outputs["icon-16.png"]), (32, outputs["icon-32.png"])])
    outputs["fedora-logo-sprite.png"] = outputs["icon-128.png"]

    # Brand lockups: dark-background (GDM, Plymouth, Anaconda sidebar) and light-background.
    dark_lockup = render_lockup(260, 64, RGBA_LIGHT_INK, RGBA_MUTED_LIGHT, bg=None)
    outputs["system-logo-white.png"] = dark_lockup
    outputs["fedora-gdm-logo.png"] = dark_lockup
    outputs["watermark.png"] = dark_lockup
    outputs["sidebar-logo.png"] = dark_lockup

    outputs["fedora-logo.png"] = render_lockup(260, 64, RGBA_DARK_INK, RGBA_MUTED_DARK, bg=None)
    outputs["fedora-logo-small.png"] = render_lockup(180, 44, RGBA_DARK_INK, RGBA_MUTED_DARK, bg=None)

    # Installer & Plymouth chrome.
    outputs["sidebar-bg.png"] = render_sidebar_bg()
    outputs["topbar-bg.png"] = render_topbar_bg()
    outputs["background-tile.png"] = encode_rgba_png(64, 64, make_canvas(64, 64, bg=RGBA_DARK_CANVAS))
    outputs["syslinux-splash.png"] = render_syslinux_splash()
    outputs["redhat.css"] = REDHAT_CSS
    outputs["ATTRIBUTION.txt"] = ATTRIBUTION_TXT
    return outputs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="write generated assets to appliance/logos/assets/")
    group.add_argument("--check", action="store_true", help="verify checked-in assets match generated bytes")
    args = parser.parse_args(argv)

    outputs = generate_all()
    if args.write:
        ASSETS.mkdir(parents=True, exist_ok=True)
        for name, data in sorted(outputs.items()):
            (ASSETS / name).write_bytes(data)
        # Remove any stale files not produced by the generator.
        for existing in sorted(ASSETS.iterdir()):
            if existing.is_file() and existing.name not in outputs:
                existing.unlink()
        print(f"generate.py: wrote {len(outputs)} assets into {ASSETS}")
        return 0

    mismatches = []
    for name, expected in sorted(outputs.items()):
        path = ASSETS / name
        if not path.is_file():
            mismatches.append(f"missing {name}")
        elif path.read_bytes() != expected:
            mismatches.append(f"differs {name}")
    if ASSETS.is_dir():
        for existing in sorted(ASSETS.iterdir()):
            if existing.is_file() and existing.name not in outputs:
                mismatches.append(f"unexpected {existing.name}")
    if mismatches:
        print("generate.py: assets out of date:\n  " + "\n  ".join(mismatches), file=sys.stderr)
        return 1
    print(f"generate.py: {len(outputs)} assets match canonical 4-row Ledger O generator")
    return 0


if __name__ == "__main__":
    sys.exit(main())
