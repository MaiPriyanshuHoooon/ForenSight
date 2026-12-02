#!/usr/bin/env bash
# Seeds an open LUKS2 volume mounted at /mnt/lukstest so the memory key scan has a real master key to recover and prove.
set -euo pipefail
command -v cryptsetup >/dev/null || sudo apt-get install -y cryptsetup-bin >/dev/null
IMG=/var/tmp/lukstest.img
[[ -f $IMG ]] || truncate -s 128M "$IMG"
if ! sudo cryptsetup isLuks "$IMG"; then
  printf 'ForenSight-Seed-2026!' | sudo cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 --pbkdf pbkdf2 --batch-mode "$IMG" -
fi
[[ -e /dev/mapper/lukstest ]] || printf 'ForenSight-Seed-2026!' | sudo cryptsetup open "$IMG" lukstest -
sudo blkid /dev/mapper/lukstest >/dev/null || sudo mkfs.ext4 -q /dev/mapper/lukstest
sudo mkdir -p /mnt/lukstest
mountpoint -q /mnt/lukstest || sudo mount /dev/mapper/lukstest /mnt/lukstest
echo 'luks seed file' | sudo tee /mnt/lukstest/secret.txt >/dev/null
sudo cryptsetup status lukstest | head -8
