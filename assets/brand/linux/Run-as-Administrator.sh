#!/bin/sh
# Launch ForenSight with root rights — the Linux equivalent of Windows' "Run as administrator".
#
# Double-click it (choose "Run" if your file manager asks), or run it from a terminal.
#
# pkexec is preferred: it raises the desktop's own graphical password dialog. sudo is the fallback
# for a machine without PolicyKit, and needs a terminal.
#
# HOME and SUDO_USER are passed through deliberately. Under root, .NET resolves the Desktop through
# the EFFECTIVE user, so without them a finished scan writes its report to /root/Desktop — a
# directory your own account cannot list. The application reads these two to recover who you are.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
GUI="$DIR/ForenSight"
[ -x "$GUI" ] || { echo "ForenSight not found beside this script ($GUI)" >&2; exit 1; }

WHO=$(id -un)
[ "$(id -u)" -eq 0 ] && { echo "Already root — launching directly."; exec "$GUI" "$@"; }

if command -v pkexec >/dev/null 2>&1; then
  exec pkexec env HOME="$HOME" SUDO_USER="$WHO" \
       DISPLAY="${DISPLAY:-}" XAUTHORITY="${XAUTHORITY:-}" \
       WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" \
       "$GUI" "$@"
fi

echo "pkexec not found — falling back to sudo (this needs a terminal)."
exec sudo env HOME="$HOME" SUDO_USER="$WHO" "$GUI" "$@"
