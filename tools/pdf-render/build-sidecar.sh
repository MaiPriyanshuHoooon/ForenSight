#!/usr/bin/env bash
# Builds one sidecar slot of the PDF page render helper (Gateway #16 §A.1 Option A):
#   <sidecar>/pdf-render/<slot>/pdf-render[.exe]   ForenSight's NativeAOT helper (this folder)
#   <sidecar>/pdf-render/<slot>/<pdfium library>   pdfium prebuilt by bblanchon/pdfium-binaries, pinned below
#   <sidecar>/pdf-render/<slot>/licenses/          pdfium-binaries LICENSE + every bundled licence text
#
#   tools/pdf-render/build-sidecar.sh <sidecar-root> <rid>      rid: osx-arm64 | osx-x64 | linux-x64 | win-x64
#
# DEV/BUILD TIME ONLY — the one network fetch is here, never at scan time. NativeAOT cannot cross OS, so run
# each rid on its own OS (osx-x64 builds on an arm64 Mac). The helper runs on-scene only after the operator
# pins both files in the signed acquirer manifest (docs/decisions/critical-hits-thumbnails.md §A.1 ceremony).
set -euo pipefail

# Pinned release: tag here, SHA-256 of each archive per rid below (GitHub release asset digests, re-verified on download).
PDFIUM_TAG="chromium/8125"

[ $# -eq 2 ] || { echo "usage: $0 <sidecar-root> <osx-arm64|osx-x64|linux-x64|win-x64>" >&2; exit 2; }
SIDECAR="$1"; RID="$2"
case "$RID" in
  osx-arm64) SLOT=macos-arm64; ASSET=mac-arm64; LIB=lib/libpdfium.dylib; HELPER=pdf-render;     PIN=4939bd935ac83ddc09a3a4f038bc43a19cea1660316a3667f26cb07a070e139d ;;
  osx-x64)   SLOT=macos-x64;   ASSET=mac-x64;   LIB=lib/libpdfium.dylib; HELPER=pdf-render;     PIN=8a5193535b80c7215d8932f6647ae5097465b6dba2811602c21e120c2af112b0 ;;
  linux-x64) SLOT=linux-x64;   ASSET=linux-x64; LIB=lib/libpdfium.so;    HELPER=pdf-render;     PIN=e1c3ce6e270cb5e0c20816b379ad9f2c1309972697c505f508de92bf5e7d6659 ;;
  win-x64)   SLOT=windows-x64; ASSET=win-x64;   LIB=bin/pdfium.dll;      HELPER=pdf-render.exe; PIN=9a964261760cff52570aabf038ab346d3a5034dd8b30d0d5fe8861235d356b8b ;;
  *) echo "unknown rid: $RID" >&2; exit 2 ;;
esac
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$SIDECAR/pdf-render/$SLOT"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pdfium-fetch.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT/licenses"

# 1. pdfium: download, verify the pin BEFORE extracting, extract into its own empty folder.
URL="https://github.com/bblanchon/pdfium-binaries/releases/download/${PDFIUM_TAG//\//%2F}/pdfium-$ASSET.tgz"
curl -fsSL -o "$WORK/pdfium.tgz" "$URL"
GOT="$(sha "$WORK/pdfium.tgz")"
[ "$GOT" = "$PIN" ] || { echo "SHA-256 MISMATCH for pdfium-$ASSET.tgz: got $GOT, pinned $PIN" >&2; exit 1; }
mkdir "$WORK/x"
tar -xzf "$WORK/pdfium.tgz" -C "$WORK/x"
cp "$WORK/x/$LIB" "$OUT/"
cp "$WORK/x/LICENSE" "$OUT/licenses/pdfium-binaries-LICENSE.txt"
cp "$WORK/x/licenses/"* "$OUT/licenses/"
cp "$WORK/x/VERSION" "$OUT/licenses/pdfium-VERSION.txt"

# 2. The helper: NativeAOT, self-contained, one file. NuGetAudit off: the advisory fetch hangs offline and never changes the bytes.
dotnet publish "$HERE/PdfRender.csproj" -c Release -r "$RID" -p:NuGetAudit=false -o "$WORK/pub" >/dev/null
cp "$WORK/pub/$HELPER" "$OUT/"

echo "pdf-render/$SLOT ready (pdfium $PDFIUM_TAG):"
for f in "$HELPER" "$(basename "$LIB")"; do echo "  pdf-render/$SLOT/$f  sha256=$(sha "$OUT/$f")"; done
echo "These two digests are NOT trusted until the operator re-signs the acquirer manifest (§A.1 ceremony)."
