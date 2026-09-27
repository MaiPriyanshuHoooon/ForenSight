#!/bin/sh
# Wraps a built/published GUI or CLI output directory into a macOS .app bundle.
#
# WHY THIS EXISTS: <ApplicationIcon> in the csproj writes a Win32 icon resource into the PE, so on
# Windows the exe carries its own icon and Explorer/the taskbar pick it up with nothing else needed.
# macOS does not read icons out of an executable at all — the Dock, Finder and the ⌘-Tab switcher
# take them from the bundle's Info.plist + Resources/*.icns. So a bare `ForenSight.Gui` binary shows
# the generic placeholder icon no matter what the build embeds; only a bundle fixes it. Avalonia's
# Window.Icon is a different thing again: it covers the in-window title bar, not the Dock.
#
#   ./tools/brand/make-macos-app.sh [source-dir] [dest.app] [executable-name]
#
# Defaults to the Debug GUI build output and ./artifacts/macos.noindex/ForenSight.app (.noindex keeps Spotlight from offering a dev build over /Applications). Release packaging
# passes the CLI publish directory and `ForenSight`; VERSION and BUNDLE_ID override the plist values.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC=${1:-"$ROOT/src/ForenSight.Gui/bin/Debug/net8.0"}
APP=${2:-"$ROOT/artifacts/macos.noindex/ForenSight.app"}
BIN=${3:-ForenSight.Gui}
VERSION=${VERSION:-0.1.0}
BUNDLE_ID=${BUNDLE_ID:-dev.forensight.gui}
ICNS="$ROOT/assets/brand/forensight.icns"

[ -x "$SRC/$BIN" ] || { echo "no $BIN executable in $SRC — build first" >&2; exit 1; }
[ -f "$ICNS" ] || { echo "missing $ICNS — run tools/brand/generate-icons.py" >&2; exit 1; }

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp -R "$SRC/" "$APP/Contents/MacOS/"
cp "$ICNS" "$APP/Contents/Resources/forensight.icns"

# CFBundleExecutable must be the REAL binary, not a shell wrapper: macOS attributes the Dock tile to
# the process it launched, so a wrapper that exec's a child would leave the child showing the
# generic icon in its own tile.
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>ForenSight</string>
  <key>CFBundleDisplayName</key><string>ForenSight</string>
  <key>CFBundleExecutable</key><string>$BIN</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleIconFile</key><string>forensight</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>NSRemovableVolumesUsageDescription</key><string>ForenSight reads its licence, sidecar and case folder from the USB drive it runs from.</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

# Seal the bundle with a free ad-hoc signature. The SDK already ad-hoc signs the bare executable, but
# the bundle is assembled around it afterwards, so its signature claims resources it never sealed and
# fails verification — which Gatekeeper reports as "damaged", with no Open Anyway. A valid ad-hoc
# seal turns that into the ordinary unidentified-developer refusal, which Privacy & Security can
# override. Not a substitute for Developer ID + notarization (P4): it proves integrity, not identity.
codesign --force --deep --sign - "$APP"
codesign --verify --strict "$APP"

# Bump the bundle's mtime so LaunchServices re-reads the icon instead of serving a cached one.
touch "$APP"
echo "built $APP"
