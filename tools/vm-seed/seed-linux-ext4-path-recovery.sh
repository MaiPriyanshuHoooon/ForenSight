#!/usr/bin/env bash
# Seeds KNOWN nested paths on the REAL ext4 root filesystem for the deleted-file PATH reconstruction
# tier (docs/gateways/deleted-file-recovery.md §6, amend #11). Modelled on seed-linux-containers.sh:
# single-purpose, prints exact ground truth, safe to re-run.
#
# Unlike seed-linux-fs-recovery.sh (a loop-backed XFS volume), this seeds the mount the collector
# actually targets with --target / (ext4 root), at 1-4 directory levels deep, so reconciliation is
# path-for-path against the jbd2 journal + live-tree completion, not vibes.
#
# Usage:
#   seed-linux-ext4-path-recovery.sh            # create, delete the DEL set, print ground truth
#   seed-linux-ext4-path-recovery.sh --cleanup   # remove everything this script created (fsrecov/)
set -uo pipefail

BASE="$HOME/fsrecov"

say() { echo; echo "=== $* ==="; }

cleanup() {
  say "cleanup"
  rm -rf "$BASE"
  echo "removed $BASE"
}

if [[ "${1:-}" == "--cleanup" ]]; then
  cleanup
  exit 0
fi

rm -rf "$BASE"
mkdir -p "$BASE/alpha/beta/gamma" "$BASE/solo"

say "1. populate — DEL set (will be deleted, must be recovered with matching full paths)"
declare -a DEL_PATHS=(
  "$BASE/FORENSIGHT-PATH-DEL-L1.txt"
  "$BASE/alpha/FORENSIGHT-PATH-DEL-L2.txt"
  "$BASE/alpha/beta/FORENSIGHT-PATH-DEL-L3.txt"
  "$BASE/alpha/beta/gamma/FORENSIGHT-PATH-DEL-L4.txt"
  "$BASE/solo/FORENSIGHT-PATH-DEL-SOLO.txt"
)
for p in "${DEL_PATHS[@]}"; do
  echo "FORENSIGHT-PATH-DEL payload $(date -u +%FT%TZ) $RANDOM" > "$p"
done

say "2. populate — LIVE negative controls (kept, must NEVER be reported deleted)"
declare -a LIVE_PATHS=(
  "$BASE/FORENSIGHT-PATH-LIVE-L1.txt"
  "$BASE/alpha/FORENSIGHT-PATH-LIVE-L2.txt"
  "$BASE/alpha/beta/FORENSIGHT-PATH-LIVE-L3.txt"
  "$BASE/alpha/beta/gamma/FORENSIGHT-PATH-LIVE-L4.txt"
)
for p in "${LIVE_PATHS[@]}"; do
  echo "FORENSIGHT-PATH-LIVE payload — must stay live" > "$p"
done

sync

say "3. delete the DEL set only, sync again"
rm -f "${DEL_PATHS[@]}"
sync

say "GROUND TRUTH — must be recovered with full_path matching exactly, path_confidence complete"
printf '%s\n' "${DEL_PATHS[@]}"

say "GROUND TRUTH — must NEVER appear as deleted (negative controls, still on disk)"
printf '%s\n' "${LIVE_PATHS[@]}"

say "next steps"
cat <<EOF
  sudo src/ForenSight.Cli/bin/Debug/net8.0/triage scan -m crossplatform.deletedfiles -t / \\
    -o /tmp/out-ext4-path --license dev-license/license.forensight --case-number EXT4-PATH-SEED

  $0 --cleanup   # remove $BASE when done reconciling
EOF
