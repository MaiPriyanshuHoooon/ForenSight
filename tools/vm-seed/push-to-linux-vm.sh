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
# Untracked files (a local probe test once failed a VM run) are excluded; android-collector/ sources are read by tests.
rsync -az --delete --delete-excluded --filter='protect bin/' --filter='protect obj/' --filter='protect node_modules/' \
  --exclude 'bin/' --exclude 'obj/' --exclude 'node_modules/' --exclude '.git/' \
  --exclude-from=<(git -c core.quotepath=off ls-files -o --exclude-standard -- src tests tools assets android-collector | grep -v -E '/(bin|obj|node_modules)/' | sed 's#^#/#') \
  src tests tools assets android-collector ForenSight.sln Directory.Build.targets \
  "$VM:$REMOTE/"

skipped="$(git -c core.quotepath=off ls-files -o --exclude-standard -- src tests tools assets android-collector | grep -v -E '/(bin|obj|node_modules)/' || true)"
if [ -n "$skipped" ]; then
  n="$(printf '%s\n' "$skipped" | wc -l | tr -d ' ')"
  echo "Skipped $n untracked file(s)"
  [ "$n" -le 10 ] && printf '%s\n' "$skipped" | sed 's/^/  /'
fi
echo "pushed $REPO -> $VM:$REMOTE"
