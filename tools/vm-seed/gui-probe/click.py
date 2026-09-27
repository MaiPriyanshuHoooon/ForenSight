import ctypes
import subprocess
import sys
import time
import gi
gi.require_version("Gdk", "3.0")
gi.require_version("GdkX11", "3.0")
from gi.repository import Gdk, GdkX11

# Click at window-relative (x, y) on the ForenSight top-level via XTest, then let the caller screenshot.
x, y = int(sys.argv[1]), int(sys.argv[2])
tree = subprocess.run(["xwininfo", "-root", "-tree"], capture_output=True, text=True).stdout
disp = GdkX11.X11Display.get_default()
wins = [GdkX11.X11Window.foreign_new_for_display(disp, int(l.split()[0], 16)) for l in tree.splitlines() if '"ForenSight"' in l]
w = max((w for w in wins if w), key=lambda w: w.get_width() * w.get_height())
_, ox, oy = w.get_origin()
xl = ctypes.CDLL("libX11.so.6"); xt = ctypes.CDLL("libXtst.so.6")
xl.XOpenDisplay.restype = ctypes.c_void_p
d = ctypes.c_void_p(xl.XOpenDisplay(None))
xt.XTestFakeMotionEvent(d, -1, ox + x, oy + y, 0)
xt.XTestFakeButtonEvent(d, 1, 1, 0); xt.XTestFakeButtonEvent(d, 1, 0, 0)
xl.XFlush(d)
time.sleep(3)
print("clicked", ox + x, oy + y)
