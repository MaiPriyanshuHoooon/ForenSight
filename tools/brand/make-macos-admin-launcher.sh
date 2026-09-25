#!/bin/sh
# Builds "Run ForenSight as Administrator.app" — the macOS equivalent of Windows' right-click
# "Run as administrator", as one double-click.
#
#   ./tools/brand/make-macos-admin-launcher.sh <package-dir>
#
# WHY IT EXISTS. ForenSight is an elevated-only tool, but nothing on macOS stops it starting
# unprivileged: the scan completes, reports no error, and returns names-only rows for every
# root-gated artefact. Windows users have "Run as administrator" in the shell's context menu.
# macOS has no such gesture for an .app, so the gesture ships as its own app.
#
# HOW. The bundle's executable is a shell script that calls osascript's `with administrator
# privileges`, which raises the standard macOS authentication dialog (Touch ID or password). That is
# the supported way for an unsigned app to elevate; sudo in a Terminal is the only alternative and it
# is not a double-click.
#
# THE TRAP IT AVOIDS. Elevating alone is not enough. .NET resolves SpecialFolder.Desktop through the
# EFFECTIVE user's passwd entry, so under root a finished scan writes to /var/root/Desktop — a
# directory the operator's own account cannot even list. src/ForenSight.Gui/Models/OperatorPaths.cs
# recovers the real operator from SUDO_USER and HOME, so this launcher sets BOTH before handing over.
set -eu

PKG=${1:?usage: make-macos-admin-launcher.sh <package-dir>}
ICNS="$(cd "$(dirname "$0")/../.." && pwd)/assets/brand/forensight.icns"
APP="$PKG/Run ForenSight as Administrator.app"

[ -d "$PKG/ForenSight.app" ] || { echo "no ForenSight.app in $PKG" >&2; exit 1; }
[ -f "$ICNS" ] || { echo "missing $ICNS" >&2; exit 1; }

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ICNS" "$APP/Contents/Resources/forensight.icns"

cat > "$APP/Contents/MacOS/launch" <<'LAUNCH'
#!/bin/sh
# Resolve the real app: this bundle sits beside ForenSight.app in the same package folder.
PKG=$(cd "$(dirname "$0")/../../.." && pwd)
GUI="$PKG/ForenSight.app/Contents/MacOS/ForenSight.Gui"

if [ ! -x "$GUI" ]; then
  osascript -e 'display alert "ForenSight not found" message "Keep this launcher in the same folder as ForenSight.app." as critical'
  exit 1
fi

# Captured BEFORE elevating, while we are still the operator. Both are needed: SUDO_USER is what the
# application keys on, HOME is the fallback, and osascript sets neither.
WHO=$(id -un)
MYHOME=$HOME

# Escape single quotes for the AppleScript string, then again for the shell it builds.
esc() { printf '%s' "$1" | sed "s/'/'\\\\''/g"; }

/usr/bin/osascript \
  -e "do shell script \"HOME='$(esc "$MYHOME")' SUDO_USER='$(esc "$WHO")' nohup '$(esc "$GUI")' >/dev/null 2>&1 &\" with administrator privileges with prompt \"ForenSight needs administrator rights to read saved Wi-Fi history, other users' files, raw volumes and deleted-file records.\"" \
  || exit 1
LAUNCH
chmod +x "$APP/Contents/MacOS/launch"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Run ForenSight as Administrator</string>
  <key>CFBundleDisplayName</key><string>Run ForenSight as Administrator</string>
  <key>CFBundleExecutable</key><string>launch</string>
  <key>CFBundleIdentifier</key><string>dev.forensight.gui.elevate</string>
  <key>CFBundleIconFile</key><string>forensight</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleShortVersionString</key><string>0.9.0</string>
  <key>CFBundleVersion</key><string>0.9.0</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

touch "$APP"
echo "built $APP"
