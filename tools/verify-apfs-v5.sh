#!/bin/bash
# V5 — APFS free-space map vs diskutil on this Mac's REAL containers. Read-only raw-device reads.
# Usage:  sudo tools/verify-apfs-v5.sh            (every APFS container)
#         sudo tools/verify-apfs-v5.sh disk5       (just one)
set -u
[ "$(id -u)" = 0 ] || { echo "Run with sudo: raw /dev/rdiskN reads need root."; exit 1; }
REPO="$(cd "$(dirname "$0")/.." && pwd)"; OWNER="${SUDO_USER:-$USER}"
OUT="$REPO/tools/apfs-v5.out"; RES="$(mktemp -d)"
# Build as the operator, not root, so root leaves no build files behind.
sudo -u "$OWNER" dotnet build "$REPO/tests/ForenSight.Tests" -c Release -v q -nologo || exit 1
CONTAINERS="${*:-$(diskutil apfs list | awk '/^\+-- Container disk/{print $3}')}"
{ for c in $CONTAINERS; do
    echo "================ /dev/r$c"
    diskutil apfs list "$c" | grep -E "Capacity Not Allocated" | head -1
    FORENSIGHT_REAL_APFS_DEVICE="/dev/r$c" dotnet test "$REPO/tests/ForenSight.Tests" -c Release --no-build \
      --results-directory "$RES" --filter "FullyQualifiedName~Apfs_map_on_the_real_host" \
      --logger "console;verbosity=detailed" 2>&1 | grep -vE "^\s*$|Microsoft \(R\)|Copyright|^Test run for|^A total of"
  done; } 2>&1 | tee "$OUT"
rm -rf "$RES"; chown "$OWNER" "$OUT"
chown -R "$OWNER" "$REPO/tests/ForenSight.Tests/bin" "$REPO/tests/ForenSight.Tests/obj" 2>/dev/null
echo; echo "Saved to $OUT — PASS means the map's free bytes match diskutil's 'Capacity Not Allocated' (±1 block)."
