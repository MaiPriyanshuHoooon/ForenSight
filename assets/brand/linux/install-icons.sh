#!/bin/sh
# Puts ForenSight's logo in your Linux applications menu, dock and Alt-Tab.
#
#   cd linux-x64/desktop && ./install-icons.sh
#
# Installs under ~/.local — no root, nothing outside your own profile is touched, and nothing is
# written to the drive ForenSight lives on. Undo it with ./install-icons.sh --uninstall.
#
# WHAT THIS DOES AND DOES NOT CHANGE. The RUNNING window already carries the logo without this:
# Avalonia sets _NET_WM_ICON, so ./ForenSight shows it in its own title bar and task tile. What is
# missing without this is the desktop ENTRY — the menu item and launcher. The ForenSight FILE in a
# file manager will still show a generic icon whatever you do: a Linux executable has nowhere to
# store one, which is why the .desktop file exists at all.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${FORENSIGHT_BIN:-$(cd "$HERE/.." && pwd)/ForenSight}
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$APPS/forensight.desktop"
  for d in "$HERE"/*x*/; do
    s=$(basename "$d")
    rm -f "$ICONS/$s/apps/forensight.png"
  done
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" || true
  command -v gtk-update-icon-cache   >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICONS" || true
  echo "ForenSight desktop entry and icons removed."
  exit 0
fi

[ -x "$BIN" ] || { echo "ForenSight binary not found or not executable at: $BIN" >&2
                   echo "Run this from linux-x64/desktop, or set FORENSIGHT_BIN=/path/to/ForenSight" >&2
                   exit 1; }

for d in "$HERE"/*x*/; do
  size=$(basename "$d")
  [ -f "$d/apps/forensight.png" ] || continue
  mkdir -p "$ICONS/$size/apps"
  cp "$d/apps/forensight.png" "$ICONS/$size/apps/forensight.png"
done

# Exec must be the absolute path: the menu launches from an arbitrary working directory, and this
# drive's mount point differs on every machine.
mkdir -p "$APPS"
sed "s|^Exec=.*|Exec=\"$BIN\"|" "$HERE/forensight.desktop" > "$APPS/forensight.desktop"
chmod 644 "$APPS/forensight.desktop"

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" || true
command -v gtk-update-icon-cache   >/dev/null 2>&1 && gtk-update-icon-cache -f -t "$ICONS" || true

echo "Installed."
echo "  launcher : $APPS/forensight.desktop  ->  $BIN"
echo "  icons    : $ICONS/<size>/apps/forensight.png"
echo
echo "ForenSight should now appear in your applications menu with its logo."
echo "Some desktops need a log out and back in before they notice a new entry."
