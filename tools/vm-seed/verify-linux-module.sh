#!/usr/bin/env bash
# Real-Host Verification Gate runner for the module intelligence pass (CLAUDE.md).
#
# One command per modified module: push the working tree to the Linux VM, rebuild there, run that
# module's scan against the real host, pull the report back, and open it on the Mac. The whole
# point of the gate is that a filtering change which silently collects NOTHING passes every unit
# test, so this exists to put real output in front of a human every time.
#
#   tools/vm-seed/verify-linux-module.sh crossplatform.osmetrics
#   tools/vm-seed/verify-linux-module.sh linux.artifacts.lab --lab
set -euo pipefail

MODULE="${1:?usage: verify-linux-module.sh <module-id> [extra triage args...]}"
shift || true

VM="${LINUX_VM_HOST:-priyanshu@172.16.247.129}"
REMOTE="${LINUX_VM_PATH:-/home/priyanshu/ForenSight}"
LICENSE="${LINUX_VM_LICENSE:-/home/priyanshu/ForenSight/dev-license/license.forensight}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CASE="VERIFY-${STAMP}"
# /var/tmp, not /tmp: /tmp is a 1.7 GB tmpfs on the VM and a full sweep's carve output filled it, aborting the run.
REMOTE_OUT="/var/tmp/forensight-verify-${STAMP}"
# Big outputs (RAM captures) go to the external SSD, never the Mac disk.
OUT_ROOT="${VERIFY_OUT_ROOT:-/Volumes/exFAT/ForenSight-runs/vm-results}"
[[ -d "${OUT_ROOT%/ForenSight-runs/*}" ]] || { echo "external SSD not mounted (${OUT_ROOT}); set VERIFY_OUT_ROOT" >&2; exit 1; }
LOCAL_OUT="${OUT_ROOT}/linux/verify/${MODULE}-${STAMP}"

if ! ssh -o ConnectTimeout=8 -o BatchMode=yes "$VM" true 2>/dev/null; then
  echo "ERROR: cannot reach the Linux VM at ${VM}." >&2
  echo "  The VM must be powered on AND its guest network up — a running vmware-vmx process is not" >&2
  echo "  enough. Check the guest has an address on the 172.16.247.0/24 NAT subnet, then set" >&2
  echo "  LINUX_VM_HOST=priyanshu@<ip> if it changed." >&2
  exit 1
fi

echo "==> pushing source"
"${REPO}/tools/vm-seed/push-to-linux-vm.sh"

echo "==> building on the VM"
ssh "$VM" "cd '$REMOTE' && dotnet build ForenSight.sln -c Release" >/dev/null

# "all" runs the whole registry -- omitting --module is how the CLI expresses that. Used to measure
# an analyzer, which only sees what the collectors around it produced.
MODULE_ARG="--module '${MODULE}'"
# A template name instead of a module list -- "full-forensic-sweep" is how you exercise every
# collector at once, which an ANALYZER needs: it only ever sees what the collectors around it found.
case "$MODULE" in
  quick-triage|full-forensic-sweep|usb-device-focus) MODULE_ARG="--template '${MODULE}'" ;;
esac

echo "==> scanning module '${MODULE}' on the real host"
# Elevated: most collectors read root-owned artifacts, and an unprivileged run degrades to empty --
# which is exactly the result this gate cannot distinguish from a broken filter.
ssh "$VM" "cd '$REMOTE' && sudo dotnet run --project src/ForenSight.Cli -c Release --no-build -- \
  scan ${MODULE_ARG} --target ${LINUX_VM_TARGET:-/} --output '${REMOTE_OUT}' \
  --case-number '${CASE}' --license '${LICENSE}' $*"

# Old runs are deleted before this one lands. Each run opens a browser tab, and four stale tabs of
# the same module is how a fixed schema gets reported as still broken -- keep exactly one report per
# module so the newest is the only one open.
rm -rf "${OUT_ROOT}/linux/verify/${MODULE}-"*/ 2>/dev/null || true

echo "==> pulling results"
mkdir -p "$LOCAL_OUT"
# The CLI writes into <output>/<case-number>/, not <output>/ -- pull that level so facts.json and
# report.html land directly in $LOCAL_OUT.
rsync -az --rsync-path="sudo rsync" "$VM:${REMOTE_OUT}/${CASE}/" "$LOCAL_OUT/"
ssh "$VM" "sudo rm -rf '${REMOTE_OUT}'"

# Fact counts per sub-artifact, so a silently-empty collector is visible in the terminal before
# anyone opens the report.
python3 - "$LOCAL_OUT/facts.json" <<'PY'
import json, sys, collections
# facts.json is a JSON array on some runs and JSON Lines on others; an unparseable shape used to print
# "could not read" and hide a silently-empty collector -- the exact failure this gate exists to catch.
counts, total = collections.Counter(), 0
def facts(path):
    with open(path) as fh:
        head = fh.read(1024).lstrip()
        fh.seek(0)
        if head.startswith("["):
            yield from json.load(fh)
            return
        for line in fh:
            if line.strip():
                yield json.loads(line)
try:
    for fact in facts(sys.argv[1]):
        counts[fact.get("SubArtifact", "?")] += 1
        total += 1
except (OSError, json.JSONDecodeError) as e:
    print(f"  !! could not read facts.json: {e}"); sys.exit(1)
print(f"\n  {total} fact(s) total")
for sub, n in counts.most_common():
    print(f"  {n:>8}  {sub}")
if not total:
    print("  !! ZERO FACTS -- broken or legitimately empty? The gate says prove which.")
PY

echo
echo "==> ${LOCAL_OUT}/report.html"
open "$LOCAL_OUT/report.html"
