#!/bin/bash
# Workers sweep: macos.artifacts.lab default vs --workers 1, then a Document Text (OCR) measurement on $HOME_DIR.
# Run elevated: sudo bash tools/run-workers-sweep.sh. Build Release first, unelevated. Outputs stay on the external SSD.
set -u
REPO="/Users/priyanshu/Desktop/Forensic Tool/ForenSight"
BIN="$REPO/src/ForenSight.Cli/bin/Release/net8.0/forensight"
LIC="$REPO/dev-license/license.forensight"
ROOT="/Volumes/exFAT/ForenSight-runs/workers-sweep"
HOME_DIR="${HOME_DIR:-/Users/priyanshu}"
LOG="$ROOT/sweep.log"

[ -x "$BIN" ] || { echo "missing $BIN — run: dotnet build ForenSight.sln -c Release"; exit 1; }
mkdir -p "$ROOT"
echo "=== sweep start $(date) ===" | tee "$LOG"

run() { # name, case number, extra args...
  local name="$1" case="$2"; shift 2
  rm -rf "$ROOT/$name"
  echo "--- $name start $(date +%T)" | tee -a "$LOG"
  local t0=$(date +%s)
  "$BIN" scan --output "$ROOT/$name" --case-number "$case" --license "$LIC" "$@" > "$ROOT/$name.out" 2>&1
  local rc=$? t1=$(date +%s)
  echo "--- $name end exit=$rc wall=$((t1 - t0))s" | tee -a "$LOG"
}

run lab-default 2026-CF-0951 -m macos.artifacts.lab --lab -t /
run lab-workers1 2026-CF-0952 -m macos.artifacts.lab --lab -t / --workers 1
run docs-text 2026-CF-0953 -m crossplatform.contentextraction --lab --content-extraction -t "$HOME_DIR"

echo "=== sweep end $(date) ===" | tee -a "$LOG"
