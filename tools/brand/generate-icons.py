#!/usr/bin/env python3
"""Regenerates every shipped icon from the one finalised logo, so they can never drift apart.

Dev-machine tool only — Pillow is NOT a runtime dependency and nothing here runs at scan time.
Run from the repo root:  python3 tools/brand/generate-icons.py

Every output below is derived from the ONE finalised logo, at every size, with no simplified
small-size variant — a deliberate decision: the mark stays identical on all three platforms.

Outputs (all committed, because the build and the report embed them):
  assets/brand/forensight-1024.png   master raster
  assets/brand/forensight.ico        Windows <ApplicationIcon> / taskbar
  assets/brand/forensight.icns       macOS .app bundle
  assets/brand/linux/<n>x<n>/apps/forensight.png   freedesktop hicolor set for Linux packaging
  src/ForenSight.Gui/Assets/Brand/logo-512.png    Avalonia window icon + splash screen
  src/report-template/src/assets/forensight-mark.png   inlined into the HTML report
"""

import pathlib
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw

ROOT = pathlib.Path(__file__).resolve().parents[2]
# The plain mark — no lettering — used anywhere the logo appears at icon size beside its own
# wordmark. Baked-in text would be illegible at 16px and would read twice beside a "ForenSight"
# label.
SOURCE = ROOT / "Finalised ForenSight logo and icon.jpg"
# The splash variant, which has "FORENSIGHT" and the tagline drawn INTO the artwork. Splash only:
# it is shown full-bleed at ~1000px, where the lettering is the point.
SPLASH_SOURCE = ROOT / "assets/brand/forensight-splash-source.jpg"

# Windows ICO: every size the shell actually asks for. 256 is the Vista+ PNG-compressed entry.
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
# macOS .iconset requires these exact filenames; iconutil rejects anything else.
ICNS_SIZES = [16, 32, 64, 128, 256, 512, 1024]
# freedesktop hicolor theme sizes. A .desktop file's Icon= is resolved by looking for
# <size>x<size>/apps/forensight.png under the theme, so shipping the whole ladder is what makes the
# icon appear in GNOME/KDE menus, docks and Alt-Tab at whatever size each asks for.
LINUX_SIZES = [16, 24, 32, 48, 64, 128, 256, 512]
# Apple's Big Sur icon corner radius as a fraction of the tile. Used for every OS, not just
# macOS: one radius keeps the mark identical across Windows, macOS and Linux tiles.
RADIUS_RATIO = 0.2237
# The band of the square splash source that actually holds artwork. Measured, not guessed: rows
# outside 308..1308 are flat navy with no content, so trimming them is free. Everything inside is
# the eye or the wordmark, and cropping into it visibly decapitates the eye.
SPLASH_CONTENT_TOP, SPLASH_CONTENT_BOTTOM = 290, 1320
# Splash window WIDTH. Its height is derived from the crop above, not chosen — see main(). 885 is
# MainWindow's 1180 less 25%: full-bleed artwork at the app's own width read as larger than the app.
SPLASH_WIDTH = 885
# Height of the band holding the loading bar, under the image. Must match SplashWindow.axaml's
# bar Border: Padding="0,17" top and bottom plus a 5px ProgressBar.
SPLASH_BAR_BAND = 46


def scaled(img: Image.Image, size: int) -> Image.Image:
    """Square icon at `size`, with the corners rounded off into transparency.

    The source artwork is a hard-edged square. Every desktop shell draws app tiles as rounded
    squares, so an unrounded one reads as a foreign object next to real apps — and unlike the
    in-app marks, an OS tile has no CSS/XAML clip available to round it at display time, so the
    radius has to be baked into the pixels.

    The mask is built at 4x and downscaled, because a rounded rectangle drawn directly at 16px is
    aliased into a visible staircase. RADIUS_RATIO is Apple's Big Sur corner ratio; a plain rounded
    rect at that radius is not a true squircle superellipse, but at icon sizes the difference is
    not visible and it needs no curve maths.
    """
    ss = size * 4
    big = img.resize((ss, ss), Image.LANCZOS).convert("RGBA")
    mask = Image.new("L", (ss, ss), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, ss - 1, ss - 1], radius=round(ss * RADIUS_RATIO), fill=255)
    big.putalpha(mask)
    return big.resize((size, size), Image.LANCZOS)


def write(img: Image.Image, path: pathlib.Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scaled(img, size).save(path, optimize=True)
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

    # The splash source is square but the splash WINDOW is landscape, so the empty navy bands above
    # and below the artwork are trimmed here rather than at render time — a landscape asset in a
    # landscape window is an exact UniformToFill fit, with no letterbox bands and no distortion.
    # The window's height then follows from the trimmed aspect; it is not free to pick, because
    # forcing a shorter one would crop into the eye.
    splash = Image.open(SPLASH_SOURCE).convert("RGB")
    if splash.width != splash.height:
        print(f"splash source is not square ({splash.size}); the crop below assumes 1:1", file=sys.stderr)
        return 1
    box = (0, SPLASH_CONTENT_TOP, splash.width, SPLASH_CONTENT_BOTTOM)
    width = SPLASH_WIDTH
    height = round(width * (SPLASH_CONTENT_BOTTOM - SPLASH_CONTENT_TOP) / splash.width)
    out = ROOT / "src/ForenSight.Gui/Assets/Brand/splash.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    # 2x so it stays sharp on a HiDPI display.
    splash.crop(box).resize((width * 2, height * 2), Image.LANCZOS).save(out, optimize=True)
    print(f"splash:\n  {out.relative_to(ROOT)}  crop={box}  ({out.stat().st_size:,} bytes)")
    # The window is TALLER than the image: the loading bar sits in its own band underneath, so the
    # window height is the image row plus that band (Border Padding="0,17" + a 5px bar = 39, plus
    # rounding slack). Quote both numbers so neither gets mistaken for the other.
    print(f"  -> SplashWindow.axaml: Width=\"{width}\", image row is {height}px tall,")
    print(f"     so Height=\"{height + SPLASH_BAR_BAND}\" with the bar band beneath it.")

    print("linux hicolor set:")
    for size in LINUX_SIZES:
        write(master, ROOT / f"assets/brand/linux/{size}x{size}/apps/forensight.png", size)

    ico = ROOT / "assets/brand/forensight.ico"
    scaled(master, 256).save(ico, sizes=[(s, s) for s in ICO_SIZES])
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
            frame = scaled(master, size)
            frame.save(iconset / f"icon_{size}x{size}.png")
            if size > 16:
                frame.save(iconset / f"icon_{size // 2}x{size // 2}@2x.png")
        subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(icns)], check=True)
    print(f"icns:\n  {icns.relative_to(ROOT)}  {icns.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
