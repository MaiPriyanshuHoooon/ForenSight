#!/usr/bin/env python3
"""Regenerates every shipped icon from the one finalised logo, so they can never drift apart.

Dev-machine tool only — Pillow is NOT a runtime dependency and nothing here runs at scan time.
Run from the repo root:  python3 tools/brand/generate-icons.py

Outputs (all committed, because the build and the report embed them):
  assets/brand/forensight-1024.png   master raster, and the Linux desktop icon
  assets/brand/forensight.ico        Windows <ApplicationIcon> / taskbar
  assets/brand/forensight.icns       macOS .app bundle
  src/ForenSight.Gui/Assets/Brand/logo-512.png    Avalonia window icon + splash screen
  src/report-template/src/assets/forensight-mark.png   inlined into the HTML report
"""

import pathlib
import subprocess
import sys
import tempfile

from PIL import Image

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "Finalised ForenSight logo and icon.jpg"

# Windows ICO: every size the shell actually asks for. 256 is the Vista+ PNG-compressed entry.
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
# macOS .iconset requires these exact filenames; iconutil rejects anything else.
ICNS_SIZES = [16, 32, 64, 128, 256, 512, 1024]


def write(img: Image.Image, path: pathlib.Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img.resize((size, size), Image.LANCZOS).save(path, optimize=True)
    print(f"  {path.relative_to(ROOT)}  {size}px  {path.stat().st_size:,} bytes")


def main() -> int:
    if not SOURCE.exists():
        print(f"source logo missing: {SOURCE}", file=sys.stderr)
        return 1

    master = Image.open(SOURCE).convert("RGBA")
    if master.width != master.height:
        print(f"source is not square ({master.size}) — the icon would be letterboxed", file=sys.stderr)
        return 1

    print("rasters:")
    write(master, ROOT / "assets/brand/forensight-1024.png", 1024)
    write(master, ROOT / "src/ForenSight.Gui/Assets/Brand/logo-512.png", 512)
    # The report inlines this as a base64 data: URI, so every byte lands in every generated
    # report.html — 128px is the smallest that still looks sharp on a 2x display at 48px.
    write(master, ROOT / "src/report-template/src/assets/forensight-mark.png", 128)

    ico = ROOT / "assets/brand/forensight.ico"
    master.resize((256, 256), Image.LANCZOS).save(ico, sizes=[(s, s) for s in ICO_SIZES])
    print(f"ico:\n  {ico.relative_to(ROOT)}  {ICO_SIZES}  {ico.stat().st_size:,} bytes")

    # iconutil is the only supported way to produce a .icns; it ships with macOS.
    icns = ROOT / "assets/brand/forensight.icns"
    if sys.platform != "darwin":
        print("icns: skipped — iconutil is macOS-only, existing file left alone")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        iconset = pathlib.Path(tmp) / "forensight.iconset"
        iconset.mkdir()
        for size in ICNS_SIZES:
            scaled = master.resize((size, size), Image.LANCZOS)
            scaled.save(iconset / f"icon_{size}x{size}.png")
            if size > 16:
                scaled.save(iconset / f"icon_{size // 2}x{size // 2}@2x.png")
        subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(icns)], check=True)
    print(f"icns:\n  {icns.relative_to(ROOT)}  {icns.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
