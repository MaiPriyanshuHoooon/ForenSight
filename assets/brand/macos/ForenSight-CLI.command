#!/bin/bash
# Double-click in Finder: opens Terminal in this folder with the CLI ready to use.
# A bare CLI binary run from Finder gets no arguments, prints usage and closes, which looks broken.
cd "$(dirname "$0")" || exit 1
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
exec "${SHELL:-/bin/zsh}" -l
