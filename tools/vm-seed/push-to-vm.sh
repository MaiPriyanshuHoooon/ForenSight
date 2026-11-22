#!/usr/bin/env bash
# Push src/tests/build files to the Windows VM over SSH. VM has no rsync, so tar-over-ssh.
set -euo pipefail

VM="${VM_HOST:-Priyanshu@172.16.247.128}"
REMOTE="${VM_PATH:-C:/Users/Priyanshu/ForenSight}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

cd "$REPO"

# tar EXTRACTS OVER the remote tree — it never removes a file that was deleted here. A source file
# deleted on the Mac therefore lived on on the VM and kept compiling: a test file deleted in this
# repo failed a whole VM suite run against code it no longer matched, and the failures looked like
# real regressions. So wipe src/ and tests/ remotely first, then extract a clean copy.
ssh "$VM" "powershell -NoProfile -Command \"Get-ChildItem -Path '$REMOTE\\src','$REMOTE\\tests' -Include *.cs,*.csproj -Recurse -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue; exit 0\""

# COPYFILE_DISABLE: macOS bsdtar otherwise emits AppleDouble ._* siblings, and a ._ForenSight.sln makes MSBuild refuse the folder.
COPYFILE_DISABLE=1 tar czf - \
  --exclude='*/bin' --exclude='*/obj' --exclude='node_modules' --exclude='.git' \
  src tests tools assets ForenSight.sln Directory.Build.targets \
  | ssh "$VM" "tar xzf - -C \"$REMOTE\""

echo "pushed $REPO -> $VM:$REMOTE (stale .cs/.csproj cleared first)"
