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
# Only git-tracked files (plus their local edits): an untracked local probe test once failed a VM run, and android-collector/ sources are read by tests.
git ls-files -z src tests tools assets android-collector ForenSight.sln Directory.Build.targets \
  | COPYFILE_DISABLE=1 tar czf - --null -T - \
  | ssh "$VM" "tar xzf - -C \"$REMOTE\""

skipped="$(git -c core.quotepath=off ls-files -o --exclude-standard -- src tests tools assets android-collector | grep -v -E '/(bin|obj|node_modules)/' || true)"
if [ -n "$skipped" ]; then
  n="$(printf '%s\n' "$skipped" | wc -l | tr -d ' ')"
  echo "Skipped $n untracked file(s)"
  [ "$n" -le 10 ] && printf "%s\n" "$skipped" | sed "s/^/  /"
fi
echo "pushed $REPO -> $VM:$REMOTE (stale .cs/.csproj cleared first)"
