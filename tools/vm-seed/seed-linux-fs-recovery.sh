#!/usr/bin/env bash
# Builds a loop-backed XFS volume with EXACT, known ground truth for the XFS deleted-file recovery
# tier (docs/gateways/deleted-file-recovery-xfs-btrfs-amendment.md). Modelled on
# seed-linux-containers.sh: single-purpose, prints what it did, safe to re-run.
#
# Produces TWO artifacts:
#   1. IMG    — the main volume: a negative-control (LIVE) set that must never be reported deleted,
#      a deleted set (including a large multi-extent file and a long-name file) that must all be
#      recovered name-for-name, cleanly unmounted so the log is flushed to disk.
#   2. SNAP   — a byte-for-byte copy of IMG's backing file taken WHILE a held-open file is still
#      unlinked-but-open (mounted, holder process alive, freshly synced). This is the only correct way
#      to freeze that transient state for a test: XFS's AGI-unlinked-list is a crash-recovery structure
#      that a CLEAN unmount always drains (the kernel finishes the pending inactivation on last close),
#      so a clean unmount can never exercise that code path. Copying the backing file mid-hold, then
#      reading the copy raw (never mounting it — mounting would trigger log replay and finish the very
#      inactivation we're trying to catch), simulates "read this disk as if the box crashed right now"
#      without ever actually crashing anything.
#
# Usage:
#   seed-linux-fs-recovery.sh          # build + populate + print ground truth + loop device paths
#   seed-linux-fs-recovery.sh --cleanup  # unmount/detach/delete everything this script created
set -uo pipefail

IMG=/tmp/forensight-xfs-seed.img
SNAP=/tmp/forensight-xfs-seed-heldopen.img
MNT=/tmp/forensight-xfs-seed-mnt
HOLDER_MARKER=/tmp/forensight-xfs-seed-holder.pid

say() { echo; echo "=== $* ==="; }

cleanup() {
  say "cleanup"
  if [[ -f "$HOLDER_MARKER" ]]; then
    sudo kill "$(cat "$HOLDER_MARKER")" 2>/dev/null
    sudo rm -f "$HOLDER_MARKER"
  fi
  mountpoint -q "$MNT" && sudo umount "$MNT"
  for f in "$IMG" "$SNAP"; do
    dev=$(losetup -j "$f" 2>/dev/null | cut -d: -f1)
    [[ -n "$dev" ]] && sudo losetup -d "$dev" 2>/dev/null && echo "detached $dev ($f)"
  done
  rm -f "$IMG" "$SNAP"
  rmdir "$MNT" 2>/dev/null
  echo "done"
}

if [[ "${1:-}" == "--cleanup" ]]; then
  cleanup
  exit 0
fi

say "1. create + format the volume (512 MiB, XFS v5 default: CRC + bigtime)"
sudo losetup -D 2>/dev/null
dd if=/dev/zero of="$IMG" bs=1M count=512 status=none
LOOP=$(sudo losetup -fP --show "$IMG")
echo "LOOP=$LOOP"
sudo mkfs.xfs -f -b size=4096 "$LOOP" >/dev/null
mkdir -p "$MNT"
sudo mount "$LOOP" "$MNT"

say "2. populate — negative controls (LIVE, must never be reported deleted)"
sudo mkdir -p "$MNT/dirA" "$MNT/dirB"
for i in 1 2 3 4 5; do
  echo "FORENSIGHT-LIVE-STAY-$i $(date -u +%FT%TZ)" | sudo tee "$MNT/FORENSIGHT-LIVE-$(printf %02d "$i").txt" >/dev/null
done

say "3. populate — deleted set (20 files across root/dirA/dirB, known content)"
for i in $(seq -w 1 20); do
  dest="$MNT"
  [[ $((10#$i % 3)) -eq 1 ]] && dest="$MNT/dirA"
  [[ $((10#$i % 3)) -eq 2 ]] && dest="$MNT/dirB"
  echo "FORENSIGHT-DELETED-$i payload $(head -c 32 /dev/urandom | base64 | tr -d '\n')" \
    | sudo tee "$dest/FORENSIGHT-DELETED-$i.txt" >/dev/null
done

say "4. edge case — large multi-extent file (3 MiB, forces di_format=extents with >1 extent)"
sudo dd if=/dev/urandom of="$MNT/dirA/FORENSIGHT-DELETED-LARGE.bin" bs=1M count=3 status=none

say "5. edge case — long filename (well under the 255-byte XFS limit, but far past typical)"
LONGNAME="FORENSIGHT-DELETED-LONGNAME-$(printf 'x%.0s' $(seq 1 180)).txt"
echo "long-name payload" | sudo tee "$MNT/dirB/$LONGNAME" >/dev/null

say "6. edge case — file deleted while still held open (for the AGI unlinked list)"
echo "FORENSIGHT-HELDOPEN payload" | sudo tee "$MNT/FORENSIGHT-HELDOPEN-01.txt" >/dev/null
sudo bash -c "exec 200<'$MNT/FORENSIGHT-HELDOPEN-01.txt'; echo \$\$ > '$HOLDER_MARKER'; exec sleep 600" \
  </dev/null >/dev/null 2>&1 &
disown
# wait for the holder to actually open the fd before we unlink under it
for _ in $(seq 1 50); do [[ -s "$HOLDER_MARKER" ]] && break; sleep 0.1; done
HOLDER_PID=$(cat "$HOLDER_MARKER" 2>/dev/null || echo "")
echo "holder pid: $HOLDER_PID"

say "7. delete the deleted set + the held-open file, sync"
sudo rm -f "$MNT"/FORENSIGHT-DELETED-*.txt "$MNT"/dirA/FORENSIGHT-DELETED-*.* "$MNT"/dirB/FORENSIGHT-DELETED-*.*
sudo rm -f "$MNT/FORENSIGHT-HELDOPEN-01.txt"
sync

say "8. snapshot the backing file WHILE the holder is still alive (freezes the AGI-unlinked state)"
sudo cp --sparse=never "$IMG" "$SNAP"
echo "snapshot written to $SNAP (holder pid $HOLDER_PID still alive at copy time)"

say "9. release the holder, sync, unmount the main volume cleanly"
# The holder runs as root (it opened the fd via sudo), so releasing it needs sudo too — a plain kill
# here silently no-ops (wrong owner) and was the original bug: umount then fails "target is busy"
# forever because the fd never actually closes.
if [[ -n "$HOLDER_PID" ]]; then
  sudo kill "$HOLDER_PID" 2>/dev/null
  for _ in $(seq 1 50); do kill -0 "$HOLDER_PID" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$HOLDER_PID" 2>/dev/null && sudo kill -9 "$HOLDER_PID" 2>/dev/null
fi
sudo rm -f "$HOLDER_MARKER"
sync
sudo umount "$MNT" || { echo "FATAL: umount still busy — the holder fd did not close"; exit 1; }
sudo losetup -d "$LOOP"

say "10. reattach both images read-only-in-spirit (never mount SNAP — mounting replays the log)"
LOOP_MAIN=$(sudo losetup -fP --show -r "$IMG")
LOOP_SNAP=$(sudo losetup -fP --show -r "$SNAP")
echo "MAIN (deleted-set ground truth, cleanly unmounted): $LOOP_MAIN"
echo "SNAP (held-open/AGI-unlinked ground truth, NEVER mount this): $LOOP_SNAP"

say "GROUND TRUTH — must all be recovered, name-for-name, from \$LOOP_MAIN"
for i in $(seq -w 1 20); do echo "FORENSIGHT-DELETED-$i.txt"; done
echo "FORENSIGHT-DELETED-LARGE.bin (3 MiB, multi-extent)"
echo "$LONGNAME (long name)"

say "GROUND TRUTH — must NEVER appear as deleted (negative controls)"
for i in 1 2 3 4 5; do echo "FORENSIGHT-LIVE-$(printf %02d "$i").txt"; done

say "GROUND TRUTH — held-open, must be recovered from \$LOOP_SNAP via the AGI unlinked list"
echo "FORENSIGHT-HELDOPEN-01.txt"

say "next steps"
cat <<EOF
  sudo ./triage scan -m crossplatform.deletedfiles -t $LOOP_MAIN -o /tmp/out-main \\
    --license dev-license/license.forensight --case-number XFS-SEED
  sudo ./triage scan -m crossplatform.deletedfiles -t $LOOP_SNAP -o /tmp/out-snap \\
    --license dev-license/license.forensight --case-number XFS-SEED-HELDOPEN

  $0 --cleanup   # tear everything down when done
EOF
