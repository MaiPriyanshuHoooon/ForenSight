#!/usr/bin/env python3
"""Render the macOS DMG window background (UI.md "Dark Glass") at 1x and 2x.

Run by hand when the layout changes; the TIFF it produces is committed and the CI build only reads it.
Layout coordinates are shared with dmg-settings.py through LAYOUT so the art and the icons never drift.

    python3 tools/brand/make-dmg-background.py      # needs Pillow; writes assets/brand/macos/
"""
from pathlib import Path
import subprocess
import tempfile

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[2]
FONTS = ROOT / "src/ForenSight.Gui/Assets/Fonts"
OUT = ROOT / "assets/brand/macos"

# Points; shared with dmg-settings.py.
from dmg_layout import LAYOUT

# UI.md tokens.
BG_BASE, BG_SURFACE, BG_TERTIARY = "#0f172a", "#1e293b", "#334155"
CYAN, BLUE = "#06b6d4", "#3b82f6"
TEXT_PRIMARY, TEXT_SECONDARY, TEXT_MUTED = "#f8fafc", "#cbd5e1", "#64748b"
# Finder draws icon labels black in Light Mode and white in Dark Mode, and a DMG cannot choose.
# #64748b (relative luminance ~0.17) gives both roughly 4.5:1, so the label plates use it.
LABEL_PLATE = "#64748b"


def hex_rgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def font(name, size):
    return ImageFont.truetype(str(FONTS / name), size)


def render(scale):
    w, h = (v * scale for v in LAYOUT["window"])
    s = lambda v: int(round(v * scale))

    # Finder paints white past the image edge when the window is resized, so the art is a big canvas
    # with the layout in its top-left and the gradient continuing (fading to base) beyond the window.
    cw, ch = (v * scale for v in LAYOUT["canvas"])

    # 135-degree base -> surface -> base gradient (UI.md --page-gradient), scaled to the window.
    ys, xs = np.mgrid[0:ch, 0:cw].astype(np.float32)
    m = np.clip(1 - np.abs(xs / w + ys / h - 1), 0, 1)[..., None]
    a, b = np.array(hex_rgb(BG_BASE), np.float32), np.array(hex_rgb(BG_SURFACE), np.float32)
    img = Image.fromarray((a + (b - a) * m).astype(np.uint8), "RGB")

    # A soft cyan glow behind the drag arrow: the one place the eye should land.
    glow = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse((s(230), s(105), s(430), s(195)), fill=hex_rgb(CYAN) + (46,))
    img = Image.alpha_composite(img.convert("RGBA"), glow.filter(ImageFilter.GaussianBlur(s(28))))
    d = ImageDraw.Draw(img)

    # Wordmark.
    d.text((s(28), s(22)), "ForenSight", font=font("IBMPlexSans-SemiBold.ttf", s(18)), fill=TEXT_PRIMARY)
    d.text((s(28), s(46)), "On-scene DFIR triage", font=font("IBMPlexSans-Regular.ttf", s(11)), fill=TEXT_MUTED)

    # Drag arrow, cyan to blue, between the two top icons.
    y = LAYOUT["app"][1]
    x0, x1 = s(LAYOUT["app"][0] + 70), s(LAYOUT["applications"][0] - 78)
    steps = x1 - x0
    c0, c1 = hex_rgb(CYAN), hex_rgb(BLUE)
    for i in range(steps):
        t = i / steps
        col = tuple(int(c0[k] + (c1[k] - c0[k]) * t) for k in range(3))
        d.line((x0 + i, s(y) - s(2), x0 + i, s(y) + s(2)), fill=col)
    d.polygon([(x1 + s(16), s(y)), (x1, s(y) - s(10)), (x1, s(y) + s(10))], fill=BLUE)

    # Label-sized pills: one line for the top row, two for the row whose README names wrap in Finder.
    def plate(cx, cy_icon, width, height):
        top = cy_icon + LAYOUT["icon_size"] / 2 + 5
        d.rounded_rectangle((s(cx - width / 2), s(top), s(cx + width / 2), s(top + height)),
                            radius=s(height / 2 if height < 30 else 9), fill=LABEL_PLATE)

    for key in ("app", "applications"):
        plate(LAYOUT[key][0], LAYOUT[key][1], 112, 24)
    for x in LAYOUT["row2_x"]:
        plate(x, LAYOUT["row2_y"], 136, 38)

    # Instructions: the two supported ways to use the tool, then the licence consequence.
    def line(y, lead, rest, size=13):
        f_lead, f_rest = font("IBMPlexSans-SemiBold.ttf", s(size)), font("IBMPlexSans-Regular.ttf", s(size))
        wl, wr = d.textlength(lead, font=f_lead), d.textlength(rest, font=f_rest)
        x = (w - (wl + wr)) / 2
        d.text((x, s(y)), lead, font=f_lead, fill=CYAN)
        d.text((x + wl, s(y)), rest, font=f_rest, fill=TEXT_PRIMARY)

    def centered(y, text, size, fill, weight="Regular"):
        f = font(f"IBMPlexSans-{weight}.ttf", s(size))
        d.text(((w - d.textlength(text, font=f)) / 2, s(y)), text, font=f, fill=fill)

    line(248, "For Local Analysis: ", "Drag ForenSight to Applications.")
    line(274, "For Portable / Field Triage: ", "Copy ForenSight directly to your external USB drive.")
    centered(303, "A licence binds to the drive ForenSight runs from — Applications and a USB drive each need their own.",
             10.5, TEXT_SECONDARY)

    d.line((s(40), s(333), w - s(40), s(333)), fill=BG_TERTIARY, width=max(1, s(1)))
    centered(343, "For field use, copy these onto the drive too — the command-line tool and the guides.",
             10.5, TEXT_MUTED)
    return img.convert("RGB")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # Only the TIFF is committed; the per-scale PNGs are intermediates.
    with tempfile.TemporaryDirectory() as tmp:
        one, two = Path(tmp) / "dmg-background.png", Path(tmp) / "dmg-background@2x.png"
        render(1).save(one)
        render(2).save(two)
        # One multi-resolution TIFF, so Finder picks the 2x art on Retina.
        subprocess.run(["tiffutil", "-cathidpicheck", str(one), str(two),
                        "-out", str(OUT / "dmg-background.tiff")], check=True)
    print("wrote", OUT / "dmg-background.tiff")


if __name__ == "__main__":
    main()
