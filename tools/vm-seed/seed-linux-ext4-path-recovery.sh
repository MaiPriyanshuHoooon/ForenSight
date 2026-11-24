#!/usr/bin/env bash
# Seeds KNOWN nested paths on the REAL ext4 root filesystem for the deleted-file PATH reconstruction
# tier (docs/decisions/deleted-file-recovery.md §6, amend #11). Modelled on seed-linux-containers.sh:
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
# Every filename this script creates carries this run's stamp -- the DEL/LIVE sets included, not just
# the htree set. A re-run's opening `rm -rf "$BASE"` genuinely deletes the
# PREVIOUS generation, so without a per-run stamp those older names show up (correctly) as deleted and
# read as false positives against this run's live controls — measured 397 of 400 before this was added.
GEN="$(date -u +%H%M%S)"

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
  "$BASE/FORENSIGHT-PATH-DEL-${GEN}-L1.txt"
  "$BASE/alpha/FORENSIGHT-PATH-DEL-${GEN}-L2.txt"
  "$BASE/alpha/beta/FORENSIGHT-PATH-DEL-${GEN}-L3.txt"
  "$BASE/alpha/beta/gamma/FORENSIGHT-PATH-DEL-${GEN}-L4.txt"
  "$BASE/solo/FORENSIGHT-PATH-DEL-${GEN}-SOLO.txt"
)
for p in "${DEL_PATHS[@]}"; do
  echo "FORENSIGHT-PATH-DEL payload $(date -u +%FT%TZ) $RANDOM" > "$p"
done

say "2. populate — LIVE negative controls (kept, must NEVER be reported deleted)"
declare -a LIVE_PATHS=(
  "$BASE/FORENSIGHT-PATH-LIVE-${GEN}-L1.txt"
  "$BASE/alpha/FORENSIGHT-PATH-LIVE-${GEN}-L2.txt"
  "$BASE/alpha/beta/FORENSIGHT-PATH-LIVE-${GEN}-L3.txt"
  "$BASE/alpha/beta/gamma/FORENSIGHT-PATH-LIVE-${GEN}-L4.txt"
)
for p in "${LIVE_PATHS[@]}"; do
  echo "FORENSIGHT-PATH-LIVE payload — must stay live" > "$p"
done

sync

say "3. populate — htree-sized directory (Phase 2 §3.4/§5: force ext4's htree promotion past one 4 KiB"
echo "block, so a deleted subset proves the directory-block slack scan recovers real names from htree"
echo "LEAF blocks without fabricating one out of an htree INDEX block)"
# Created BEFORE any deletion, deliberately. When this ran after step 4's rm, ext4 handed the 600 new
# files the inode numbers the DEL set had just freed -- so /fsrecov/htree itself took inode 2362250,
# the very number recorded as ground truth for FORENSIGHT-PATH-DEL-L1.txt, and the join key contradicted
# itself. Nothing this script deletes may have its inode recycled by something this script creates.
HTREE_DIR="$BASE/htree"
mkdir -p "$HTREE_DIR"
declare -a HTREE_DEL_PATHS=()
declare -a HTREE_LIVE_PATHS=()
for i in $(seq -w 1 600); do
  p="$HTREE_DIR/h${GEN}_$i.txt"
  echo "FORENSIGHT-HTREE payload $i" > "$p"
  if (( 10#$i % 3 == 0 )); then
    HTREE_DEL_PATHS+=("$p")
  else
    HTREE_LIVE_PATHS+=("$p")
  fi
done
sync

say "4. record every to-be-deleted file's INODE NUMBER, then delete, sync again"
# Reconciling by filename alone cannot tell "the inode was never recovered" from "it was recovered but
# unnamed" -- two completely different bugs. The inode number is the join key, and it is only readable
# while the file still exists.
declare -a DEL_INODES=()
for p in "${DEL_PATHS[@]}"; do
  DEL_INODES+=("$(stat -c %i "$p")")
done
declare -a HTREE_DEL_INODES=()
for p in "${HTREE_DEL_PATHS[@]}"; do
  HTREE_DEL_INODES+=("$(stat -c %i "$p")")
done
rm -f "${DEL_PATHS[@]}" "${HTREE_DEL_PATHS[@]}"
sync

say "GROUND TRUTH — must be recovered with full_path matching exactly, path_confidence complete"
for i in "${!DEL_PATHS[@]}"; do
  echo "inode=${DEL_INODES[$i]}  ${DEL_PATHS[$i]}"
done
echo "(htree set, ${#HTREE_DEL_PATHS[@]} files — inode<TAB>path, machine-readable for reconciliation):"
for i in "${!HTREE_DEL_PATHS[@]}"; do
  echo "htree-inode=${HTREE_DEL_INODES[$i]}  ${HTREE_DEL_PATHS[$i]}"
done

say "GROUND TRUTH — must NEVER appear as deleted (negative controls, still on disk)"
printf '%s\n' "${LIVE_PATHS[@]}"
echo "(htree set, ${#HTREE_LIVE_PATHS[@]} files kept live — the remaining two of every three h*.txt)"

say "next steps"
cat <<EOF
  sudo src/ForenSight.Cli/bin/Debug/net8.0/triage scan -m crossplatform.deletedfiles -t / \\
    -o /tmp/out-ext4-path --license dev-license/license.forensight --case-number EXT4-PATH-SEED

  $0 --cleanup   # remove $BASE when done reconciling
EOF
