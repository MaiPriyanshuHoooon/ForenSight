import subprocess
import sys
import gi
gi.require_version("Gdk", "3.0")
gi.require_version("GdkX11", "3.0")
from gi.repository import Gdk, GdkX11

# Rootless XWayland paints nothing on the root window, so capture the named top-level itself.
tree = subprocess.run(["xwininfo", "-root", "-tree"], capture_output=True, text=True).stdout
ids = [l.split()[0] for l in tree.splitlines() if '"ForenSight"' in l]
disp = GdkX11.X11Display.get_default()
best = None
for xid in ids:
    w = GdkX11.X11Window.foreign_new_for_display(disp, int(xid, 16))
    if w and w.get_width() > 200 and (best is None or w.get_width() * w.get_height() > best.get_width() * best.get_height()):
        best = w
print("windows:", ids, "chosen:", best.get_width() if best else None, best.get_height() if best else None)
Gdk.pixbuf_get_from_window(best, 0, 0, best.get_width(), best.get_height()).savev(sys.argv[1], "png", [], [])
