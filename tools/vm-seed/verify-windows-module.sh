#!/usr/bin/env bash
# Real-Host Verification Gate runner for the Windows phase of the module intelligence pass
# (CLAUDE.md). Sibling of verify-linux-module.sh, but the Windows VM has NO .NET SDK, so this
# publishes a self-contained win-arm64 binary on the Mac and copies it over — there is no
# `dotnet run` on the far side.
#
#   tools/vm-seed/verify-windows-module.sh windows.artifacts.lab --lab
#   tools/vm-seed/verify-windows-module.sh full-forensic-sweep --lab
#
# Debug, not Release: Directory.Build.targets' release anchor guard refuses to publish a Release
# binary carrying the committed DEV trust anchor, and the dev licence is exactly what this runs on.
set -euo pipefail

MODULE="${1:?usage: verify-windows-module.sh <module-id|template> [extra triage args...]}"
shift || true

VM="${WIN_VM_HOST:-Priyanshu@172.16.247.128}"
REMOTE="${WIN_VM_PATH:-C:/ForenSight}"
RID="${WIN_VM_RID:-win-arm64}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CASE="VERIFY-${STAMP}"
REMOTE_OUT="C:/ForenSight/out/${STAMP}"
# Big outputs (RAM captures) go to the external SSD, never the Mac disk.
OUT_ROOT="${VERIFY_OUT_ROOT:-/Volumes/exFAT/ForenSight-runs/vm-results}"
[[ -d "${OUT_ROOT%/ForenSight-runs/*}" ]] || { echo "external SSD not mounted (${OUT_ROOT}); set VERIFY_OUT_ROOT" >&2; exit 1; }
LOCAL_OUT="${OUT_ROOT}/windows/verify/${MODULE}-${STAMP}"

if ! ssh -o ConnectTimeout=8 -o BatchMode=yes "$VM" "exit" 2>/dev/null; then
  echo "ERROR: cannot reach the Windows VM at ${VM}." >&2
  echo "  The VM must be powered on AND its guest network up — a running vmware-vmx process is not" >&2
  echo "  enough, the guest MAC needs an ARP entry. Sweep 172.16.247.0/24, then set" >&2
  echo "  WIN_VM_HOST=Priyanshu@<ip> if DHCP moved it." >&2
  exit 1
fi

echo "==> publishing ${RID} self-contained (no .NET on the VM)"
PUB="${REPO}/artifacts/win-verify"
rm -rf "$PUB"
# DOTNET_SYSTEM_NET_DISABLEIPV6: NuGet restore hangs indefinitely in SYN_SENT against nuget.org's
# IPv6 address on this network. Every package is already in the global cache, so the hang is pure
# dead time — forcing IPv4 makes restore complete in ~2s instead of never.
export DOTNET_SYSTEM_NET_DISABLEIPV6=1
# BaseOutputPath keeps this cross-RID build OUT of src/ForenSight.Cli/bin. The CLI integrity
# fixtures locate the binary by taking the NEWEST forensight.dll anywhere under that bin directory, so a
# win-arm64 build left there wins the race and then fails to start on the Mac ("libhostpolicy.dylib
# not found"), breaking six tests that have nothing to do with the change under test. A verification
# tool must not alter how the local suite behaves.
#
# BaseOutputPath only, NOT BaseIntermediateOutputPath: one intermediate path on the command line is
# shared by all three projects, which collapses their obj/ together and fails the build with
# duplicate assembly attributes. obj/ is left where it is, and the fixtures never look there.
dotnet publish "${REPO}/src/ForenSight.Cli" -c Debug -r "$RID" --self-contained true \
  -p:PublishSingleFile=false \
  -p:BaseOutputPath="${REPO}/artifacts/win-build/bin/" \
  -o "$PUB" >/dev/null

echo "==> copying binary to ${VM}:${REMOTE}/bin"
ssh "$VM" "powershell -NoProfile -Command \"Remove-Item -Recurse -Force '${REMOTE}/bin' -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force -Path '${REMOTE}/bin' | Out-Null\""
# tar-over-ssh: the VM has no rsync. bsdtar's AppleDouble ._* siblings confuse nothing here but are
# pure waste over a 4 GB-RAM VM's link.
COPYFILE_DISABLE=1 tar czf - -C "$PUB" . | ssh "$VM" "tar xzf - -C '${REMOTE}/bin'"

# The licence is bound to the storage-controller fingerprint of the machine that runs it, so the
# Mac's dev-license is useless here — mint one against the VM's own fingerprint, once.
LICENSE="${REMOTE}/license.forensight"
if ! ssh "$VM" "powershell -NoProfile -Command \"Test-Path '${LICENSE}'\"" | grep -qi true; then
  echo "==> minting a dev licence bound to the VM's fingerprint"
  ssh "$VM" "powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path '${REMOTE}/prov' | Out-Null\""
  scp -q "${REPO}/tests/ForenSight.Tests/Resources/dev-provisioning.json" "$VM:${REMOTE}/prov/dev-provisioning.json"
  ssh "$VM" "& '${REMOTE}/bin/forensight.exe' license issue-dev --provisioning '${REMOTE}/prov/dev-provisioning.json' --output '${LICENSE}' --tier LAB --licensee dev-operator --days 365"
fi

MODULE_ARG="--module ${MODULE}"
case "$MODULE" in
  quick-triage|full-forensic-sweep|usb-device-focus) MODULE_ARG="--template ${MODULE}" ;;
esac

echo "==> scanning module '${MODULE}' on the real host"
# The SSH session already carries a High Mandatory Level token with SeBackup/SeDebug (sshd runs as
# SYSTEM), so the raw-volume reader works without any elevation dance.
ssh "$VM" "& '${REMOTE}/bin/forensight.exe' scan ${MODULE_ARG} --target ${WIN_VM_TARGET:-C:} --output '${REMOTE_OUT}' --case-number '${CASE}' --license '${LICENSE}' $*"

# One report per module: stale browser tabs of an old run are how a fixed schema gets reported as
# still broken.
rm -rf "${OUT_ROOT}/windows/verify/${MODULE}-"*/ 2>/dev/null || true

echo "==> pulling results"
mkdir -p "$LOCAL_OUT"
scp -q -r "$VM:${REMOTE_OUT}/${CASE}/*" "$LOCAL_OUT/"
ssh "$VM" "powershell -NoProfile -Command \"Remove-Item -Recurse -Force '${REMOTE_OUT}' -ErrorAction SilentlyContinue\""

# Fact counts per sub-artifact, so a silently-empty collector is visible in the terminal before
# anyone opens the report. A Windows facts.json can be 600 MB; it is JSON Lines -- one fact per
# line -- so this counts a line at a time and never holds the parsed list.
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
