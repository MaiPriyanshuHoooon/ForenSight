#!/bin/bash
# M0-R -- the first macOS baseline with --target / , now that M-FINDING-1 is fixed.
# Same 9 modules and flags as M0 (2026-09-21) so the two sweeps are comparable; only --target differs.
# Output and log live on the external SSD, so ForenSight writes nothing to the target's own disk.
set -u
REPO="/Users/priyanshu/Desktop/Forensic Tool/ForenSight"
BIN="$REPO/src/ForenSight.Cli/bin/Release/net8.0/forensight"
OUT="/Volumes/APFS/forensight-m0/${RUN:-M0R-TARGET-ROOT}"
LOG="/Volumes/APFS/${RUN:-m0r}-sweep.log"

rm -rf "$OUT"
echo "=== M0-R start $(date) ===" | tee "$LOG"
"$BIN" scan \
  -m crossplatform.osmetrics,crossplatform.browser,crossplatform.filecategory,crossplatform.encryption,crossplatform.liveioc,crossplatform.contentextraction,crossplatform.deletedfiles,macos.artifacts,macos.artifacts.lab \
  --target / \
  --output "$OUT" \
  --lab --content-extraction --encryption-file-triage \
  --case-number "${CASE:-2026-MAC-M0R}" \
  --license "$REPO/dev-license/license.forensight" 2>&1 | tee -a "$LOG"
echo "=== M0-R end $(date) exit=${PIPESTATUS[0]} ===" | tee -a "$LOG"
