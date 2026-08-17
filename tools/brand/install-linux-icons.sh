#!/bin/sh
# Installs the ForenSight desktop entry and its hicolor icon set for the current user, so the app
# carries its logo in the GNOME/KDE menu, the dock and Alt-Tab.
#
# The RUNNING WINDOW's icon does not depend on this — Avalonia's Window.Icon sets _NET_WM_ICON, so a
# bare `./ForenSight.Gui` already shows the logo in its own title bar and, on most shells, its task
# tile. What this adds is the desktop ENTRY: the launcher, the menu item, and the shell's ability to
# match a running window back to it (via StartupWMClass, which must equal Program.cs's WmClass).
#
#   ./tools/brand/install-linux-icons.sh [path-to-ForenSight.Gui]
#
# Installs under ~/.local, so no root is needed and nothing outside the user's own profile is
# touched. Pass a binary path to have Exec= point at it; defaults to the Debug build output.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
EXEC=${1:-"$ROOT/src/ForenSight.Gui/bin/Debug/net8.0/ForenSight.Gui"}
SRC="$ROOT/assets/brand/linux"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

[ -d "$SRC" ] || { echo "missing $SRC — run tools/brand/generate-icons.py" >&2; exit 1; }

for dir in "$SRC"/*x*/; do
    size=$(basename "$dir")
    mkdir -p "$ICONS/$size/apps"
    cp "$dir/apps/forensight.png" "$ICONS/$size/apps/forensight.png"
done

mkdir -p "$APPS"
sed "s|^Exec=.*|Exec=$EXEC|" "$SRC/forensight.desktop" > "$APPS/forensight.desktop"
chmod 644 "$APPS/forensight.desktop"

# Both caches are advisory: the entry works without a refresh, but the shell may keep showing a
# stale or generic icon until they are rebuilt. Neither tool is guaranteed present.
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -f -t "$ICONS" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$APPS" || true

echo "installed forensight.desktop -> $APPS"
echo "installed hicolor icons      -> $ICONS"
echo "Exec=$EXEC"
