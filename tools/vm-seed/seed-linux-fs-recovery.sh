#!/usr/bin/env bash
# Builds loop-backed XFS and btrfs volumes with EXACT known ground truth, for deleted-file recovery
# verification (Gateway #11 amendment). Writes a manifest of what was deleted vs kept so a recovery
# run can be reconciled name-for-name instead of eyeballed.
#
# Unlike the ext4 root volume, these are freshly made and see no background churn, so the on-disk
# deletion records survive long enough to actually be recovered.
set -euo pipefail

WORK=${WORK:-/var/tmp/fsrecov}
SIZE_MB=${SIZE_MB:-512}
say() { echo; echo "=== $* ==="; }

sudo mkdir -p "$WORK"

build_one() {                      # $1 = fstype (xfs|btrfs)
  local fs="$1"
  local img="$WORK/$fs.img" mnt="$WORK/mnt-$fs" man="$WORK/$fs-manifest.txt"

  sudo umount "$mnt" 2>/dev/null || true
  sudo rm -f "$img"; sudo mkdir -p "$mnt"
  sudo truncate -s "${SIZE_MB}M" "$img"
  sudo "mkfs.$fs" -q -f "$img" >/dev/null 2>&1 || sudo "mkfs.$fs" -f "$img" >/dev/null
  sudo mount -o loop "$img" "$mnt"
  local dev; dev=$(findmnt -no SOURCE --target "$mnt")

  # Nested dirs so path reconstruction has something to walk.
  sudo mkdir -p "$mnt/alpha/beta/gamma" "$mnt/evidence"
  sudo sh -c ": > '$man'"

  # 10 to delete, 10 to keep as negative controls. Distinct contents so content recovery is testable.
  for i in $(seq -w 1 10); do
    sudo sh -c "printf 'FORENSIGHT-DELETED-PAYLOAD-$i%.0s' \$(seq 200) > '$mnt/alpha/beta/gamma/DEL-$i.txt'"
    sudo sh -c "printf 'FORENSIGHT-LIVE-CONTROL-$i%.0s'    \$(seq 200) > '$mnt/evidence/KEEP-$i.txt'"
  done
  # Edge cases: a large file, and a very long name.
  sudo dd if=/dev/urandom of="$mnt/alpha/BIG-DELETED.bin" bs=1M count=8 status=none
  local LONG="LONG-$(printf 'n%.0s' $(seq 180)).txt"
  sudo sh -c "echo FORENSIGHT-LONGNAME > '$mnt/alpha/$LONG'"
  sync

  # Delete the marked set. One file is unlinked while still held open (XFS AGI unlinked list).
  for i in $(seq -w 1 10); do
    sudo rm -f "$mnt/alpha/beta/gamma/DEL-$i.txt"
    sudo sh -c "echo 'DEL-$i.txt' >> '$man'"
  done
  sudo rm -f "$mnt/alpha/BIG-DELETED.bin";  sudo sh -c "echo 'BIG-DELETED.bin' >> '$man'"
  sudo rm -f "$mnt/alpha/$LONG";            sudo sh -c "echo '$LONG' >> '$man'"
  sudo sh -c "exec 9<'$mnt/evidence/KEEP-10.txt'; rm -f '$mnt/evidence/KEEP-10.txt'; sync; sleep 1" || true
  sudo sh -c "echo 'KEEP-10.txt (unlinked while open)' >> '$man'"
  sync

  say "$fs — seeded on $dev (image $img)"
  echo "  deleted (ground truth):"; sudo cat "$man" | sed 's/^/    /'
  echo "  live negative controls:"; sudo ls "$mnt/evidence" | sed 's/^/    /'
  echo "  device: $dev   mount: $mnt"
}

build_one xfs
build_one btrfs

say "loop devices — leave mounted for scanning, tear down with --teardown"
losetup -a | grep fsrecov || true
