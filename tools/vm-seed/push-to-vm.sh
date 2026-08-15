#!/usr/bin/env bash
# Push src/tests/build files to the Windows VM over SSH. VM has no rsync, so tar-over-ssh.
set -euo pipefail

VM="${VM_HOST:-Priyanshu@172.16.247.128}"
REMOTE="${VM_PATH:-C:/Users/Priyanshu/ForenSight}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

cd "$REPO"
# COPYFILE_DISABLE: macOS bsdtar otherwise emits AppleDouble ._* siblings, and a ._ForenSight.sln makes MSBuild refuse the folder.
COPYFILE_DISABLE=1 tar czf - \
  --exclude='*/bin' --exclude='*/obj' --exclude='node_modules' --exclude='.git' \
  src tests tools ForenSight.sln Directory.Build.targets \
  | ssh "$VM" "tar xzf - -C \"$REMOTE\""

echo "pushed $REPO -> $VM:$REMOTE"
