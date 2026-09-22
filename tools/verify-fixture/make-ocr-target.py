#!/usr/bin/env python3
# Regenerates ocr-target.png, the committed image tools/verify-bundle.sh expects OCR to read.
import pathlib
from PIL import Image, ImageDraw, ImageFont

LINES = [
    "FORENSIGHT OCR FIXTURE",
    "hawala transfer receipt",
    "ocr.fixture@forensight.invalid",
    "reference DL 01 AB 1234",
]
FONT_CANDIDATES = [
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "C:/Windows/Fonts/arial.ttf",
]


def font(size):
    for path in FONT_CANDIDATES:
        if pathlib.Path(path).exists():
            return ImageFont.truetype(path, size)
    raise SystemExit("no TrueType font found; add one to FONT_CANDIDATES")


def main():
    image = Image.new("RGB", (1200, 420), "white")
    draw = ImageDraw.Draw(image)
    face = font(56)
    for index, line in enumerate(LINES):
        draw.text((60, 40 + index * 90), line, fill="black", font=face)
    out = pathlib.Path(__file__).with_name("ocr-target.png")
    image.save(out, optimize=True)
    print(f"wrote {out} ({out.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
