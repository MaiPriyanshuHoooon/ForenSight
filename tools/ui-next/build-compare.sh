#!/usr/bin/env bash
# Rebuilds the old and new report templates and reinjects the Mac Lab scan into both, for opening and comparing by hand.
# Usage: tools/ui-next/build-compare.sh   (set DATASET=windows-vm etc. to use another prepared scan)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN=/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next
DS="${DATASET:-mac-lab}"
cd "$ROOT/src/report-template"
npm run build >/dev/null                       # old UI -> dist/template.html
npm run build:next >/dev/null                  # new UI -> dist-next/template.html
mkdir -p "$RUN/old" "$RUN/new"
python3 "$ROOT/tools/ui-next/reinject.py" "$RUN/data/$DS.html" "$ROOT/src/report-template/dist/template.html" "$RUN/old/$DS.html"
python3 "$ROOT/tools/ui-next/reinject.py" "$RUN/data/$DS.html" "$ROOT/src/report-template/dist-next/template.html" "$RUN/new/$DS.html"
echo "old: $RUN/old/$DS.html"; echo "new: $RUN/new/$DS.html"
