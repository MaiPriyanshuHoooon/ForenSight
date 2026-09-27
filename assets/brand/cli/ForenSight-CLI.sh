#!/bin/sh
# Double-click (or "Run as a Program"): opens a terminal in this folder with the CLI ready to use.
# A file manager runs scripts with no terminal attached, so re-open inside one first.
cd "$(dirname "$0")" || exit 1
if [ ! -t 1 ]; then
  for t in x-terminal-emulator gnome-terminal konsole xfce4-terminal xterm; do
    command -v "$t" >/dev/null 2>&1 || continue
    case "$t" in
      gnome-terminal) exec gnome-terminal -- "$0" ;;
      *) exec "$t" -e "$0" ;;
    esac
  done
  exit 1
fi
./ForenSight-cli --help
cat <<'HINT'

----------------------------------------------------------------------------
This window stays open. Run commands as:

    ./ForenSight-cli list-modules
    sudo ./ForenSight-cli scan --module <id> --output <folder> \
         --case-number <number> --license ../../license.forensight

Most modules need administrator rights, hence sudo. Reports belong on this
drive (../../cases), never on the machine being examined.
----------------------------------------------------------------------------
HINT
exec "${SHELL:-/bin/bash}" -l
