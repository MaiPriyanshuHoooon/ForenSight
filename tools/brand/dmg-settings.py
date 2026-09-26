# dmgbuild settings for the ForenSight disk image. Invoked by release.yml:
#
#   dmgbuild -s tools/brand/dmg-settings.py -D stage=<package folder> "<volume name>" <out.dmg>
#
# dmgbuild writes Finder's .DS_Store itself, so the window layout needs no running Finder — the
# AppleScript route most DMG tools use is known to hang on headless CI Macs.
import os
import sys

# dmgbuild exec()s this file without __file__, so the repo root comes in as a define (CI: the checkout).
_repo = os.path.abspath(defines.get("repo", os.getcwd()))  # noqa: F821  (injected by dmgbuild)
_stage = defines["stage"]  # noqa: F821
sys.path.insert(0, os.path.join(_repo, "tools", "brand"))
from dmg_layout import LAYOUT  # one source of truth with the art

format = "UDZO"
filesystem = "HFS+"

# The app, the CLI and the guides. The CLI and guides are what a field USB copy needs alongside the app.
_row2 = ["cli", "README.txt", "README-LICENSE-ACTIVATION.txt", "README-CLI.txt"]
files = [os.path.join(_stage, "ForenSight.app")] + [os.path.join(_stage, n) for n in _row2]
symlinks = {"Applications": "/Applications"}

icon_locations = {"ForenSight.app": LAYOUT["app"], "Applications": LAYOUT["applications"]}
icon_locations.update({n: (x, LAYOUT["row2_y"]) for n, x in zip(_row2, LAYOUT["row2_x"])})

background = os.path.join(_repo, "assets", "brand", "macos", "dmg-background.tiff")
window_rect = ((200, 120), LAYOUT["window"])
icon_size = LAYOUT["icon_size"]
text_size = 12
default_view = "icon-view"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
include_icon_view_settings = True
arrange_by = None
