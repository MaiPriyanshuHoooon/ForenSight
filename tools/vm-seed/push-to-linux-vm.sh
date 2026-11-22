#!/usr/bin/env bash
# Push src/tests/build files to the Linux VM over SSH.
#
# Separate from push-to-vm.sh (Windows) rather than parameterised: that script exists in the shape it
# does only to work around two Windows problems — no rsync, and a tar extract that never deletes, so
# a source file deleted on the Mac lived on remotely and kept compiling. Linux has rsync, and
# --delete solves that properly, so sharing one script would mean carrying the workaround for a
# platform that does not need it.
set -euo pipefail

VM="${LINUX_VM_HOST:-priyanshu@172.16.247.129}"
REMOTE="${LINUX_VM_PATH:-/home/priyanshu/ForenSight}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

cd "$REPO"

ssh "$VM" "mkdir -p '$REMOTE'"

# --delete keeps the remote tree an exact mirror: a file deleted here is deleted there, so the VM can
# never build against source this repo no longer has.
# bin/obj are excluded because they hold the MAC's osx-arm64 build output — reusing it on the VM
# produces confusing runtime failures rather than a clean rebuild.
rsync -az --delete \
  --exclude 'bin/' --exclude 'obj/' --exclude 'node_modules/' --exclude '.git/' \
  src tests tools assets ForenSight.sln Directory.Build.targets \
  "$VM:$REMOTE/"

echo "pushed $REPO -> $VM:$REMOTE"
