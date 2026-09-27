# DMG window layout in points, shared by make-dmg-background.py (the art) and dmg-settings.py (the
# icon positions) so the two can never drift. No imports: dmgbuild loads this without Pillow.
LAYOUT = {
    "window": (660, 540),
    # Background art size: larger than any Finder window, so resizing never reveals white.
    "canvas": (3072, 1920),
    "icon_size": 96,
    "app": (170, 150),
    "applications": (490, 150),
    "row2_y": 430,
    "row2_x": (105, 255, 405, 555),
}
