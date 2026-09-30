# Handoff — 2026-09-29: APFS / ext4 / NTFS allocation maps for carving

Written for the next session (a fresh Claude Code chat) picking this work up cold. The agents from this
session die with it, so §6 has paste-ready briefs to relaunch them.

## 0. Read first

1. `CLAUDE.md` (Gateway Rule, Forensic Relevance Standard, Real-Host Verification Gate).
2. `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md` — **§1–§3 are binding verdicts, §4 is the build spec** (APFS +
   ext4 + NTFS, build order, fail-open reasons A1–A15 / E1–E5 / N1–N4, measured results §4.10–§4.13).
3. `docs/gateways/unallocated-carving.md` — Gateway #12, approved Option D. This work EXTENDS it; no new
   gateway review is needed.

## 1. What shipped today (committed + pushed)

- `616b8ec fix(gui/macos): show file pickers as the operator when elevated` — elevated NSOpenPanel ran as
  root (root's Desktop/Documents/Downloads). New `src/ForenSight.Gui/Views/OperatorPicker.cs` serves all
  four pickers; on elevated macOS it runs `sudo -u $SUDO_USER osascript choose file/folder`. **Verified by
  the operator on their Mac.** Windows = code only (UAC keeps the account); Linux = code only (pkexec relaunch
  passes HOME) — **Linux real-host check still open** (Ubuntu VM was off).
- A local test build `0.9.6-local` is in `/Applications/ForenSight.app` (the 0.9.5 app was moved to the old
  session scratchpad; the 0.9.5 DMG is in `~/Downloads`). Replace with the next real DMG. **No tag was
  pushed — the operator said not to cut the next tag yet.**

## 2. The allocation-map work — UNCOMMITTED, in the working tree on `main`

Goal: make `--carve-free-space-only` actually work on the three filesystems our OSes ship (before today
`AllocationMap` read FAT16/FAT32/exFAT only; NTFS/ext4 were planned but NOT built, contrary to what the
operator believed). Full surface remains the DEFAULT; free-space-only is opt-in and FAILS OPEN with a named
reason.

Files (run `git status`; `reports/` is untracked demo output — **never commit it**):
- New: `src/ForenSight.Modules/common/AllocationMap.Apfs.cs`, `AllocationMap.Ext4.cs`,
  `AllocationMap.Ntfs.cs`, `DeviceLength.cs`
- Changed: `AllocationMap.cs` (partial class, GPT, dispatch, FreeRunBuilder, BitRuns, FreeSpace.Caveat,
  partition-gap extents), `AlignedDeviceStream.cs`, `SignatureCarver.cs`, `NtfsBootSector.cs`,
  `crossplatform/CarvingModule.cs`, `MacDeletedCollector.cs`, `MftDeletedCollector.cs`, docs
  (`FEATURES-LAB-MODE.md`, `FEATURE-MATRIX.md`, `PLAN-ALLOCATION-MAP-NTFS-EXT4.md`)
- New tests: `AllocationMapExt4Tests`, `AllocationMapExt4RealFsTests`, `AllocationMapNtfsTests`,
  `AllocationMapNtfsRealFsTests`, `ApfsAllocationMapTests`, `ApfsHdiutilFixtureTests`,
  `ApfsRawDeviceCarveTests`, `ApfsRealDeviceTests`, `ApfsRealHostTests`, `DeviceLengthTests`,
  `AlignedDeviceStreamTests` (+ edits to `AllocationMapTests`, `CarvingModuleTests`, `SignatureCarverTests`)

### Bugs the Real-Host Gate caught along the way (all fixed in the tree)
1. **Raw device size unknown** on macOS (and Linux — a recorded VM sweep logged "size not reported by the
   device") → the map ALWAYS refused on real disks. Fix: `DeviceLength.Probe` (ioctl DKIOCGETBLOCKSIZE×COUNT
   / BLKGETSIZE64 / IOCTL_DISK_GET_LENGTH_INFO).
2. **First ioctl fix segfaulted** on Apple Silicon: `ioctl` is variadic; darwin-arm64 passes variadics on
   the stack. Fix: a darwin-arm64-only overload padded with six dummy args so the pointer lands at [sp].
3. **Every carved body was 0 bytes on real Mac devices**: `AlignedDeviceStream.TryWrap` probed block size
   smallest-first at offset 0 and picked 512 on a 4Kn device. Fix: probe largest-first (4096→512) +
   `ReadChunkWithRetry`. Linux VM carve was NOT affected (its NVMe genuinely serves 512).
4. PDF carved 1 byte short (dropped the EOL after `%%EOF`). Fixed.

### Verified results
- **APFS on the operator's real drives (V5, run as root):** external `disk5` map 92,410,478,592 B vs
  diskutil 92,410,474,496 B (1 block); internal FileVault `disk3` map read, caveat correctly names Data +
  Sample encrypted + 1 snapshot. `hdiutil attach -nomount` gives a user-owned `/dev/rdiskN` — real raw-device
  tests run WITHOUT sudo (ApfsRealDeviceTests: map == diskutil byte-for-byte).
- **CLI carve of an attached APFS image via `/dev/rdiskN`:** full = 8/8 files byte-identical; free-only =
  exactly the 4 deleted files, byte-identical. Reports in `reports/apfs-carve-demo-{free,full}/` (shown to
  the operator).
- **ext4:** exact match vs `dumpe2fs`/`e2freefrag` on real e2fsprogs images (256 MB, 1 KB blocks, 4 GB with
  21 BLOCK_UNINIT groups); slack PNG found full-surface, missed free-only. e2fsprogs installed:
  `/opt/homebrew/opt/e2fsprogs/sbin` (keg-only).
- **NTFS:** real `mkntfs` image matches `ntfsinfo -m` exactly (64,270,336 B). ntfsprogs was built from the
  tuxera source tarball with `--disable-ntfs-3g --enable-extras --disable-mount-helper` (no FUSE/kext; see
  the class doc of `AllocationMapNtfsRealFsTests.cs`). `pkgconf` was brew-installed for that. No
  populate-then-delete comparison possible without mounting.

## 3. Gate status

| # | Step | Status |
|---|---|---|
| 1–9 | Plan, build APFS/ext4/NTFS, V5 on real drives, demo report | ✅ |
| 10 | test-engineer | ✅ passed (added fail-open-through-CarvingModule, integrity, hostile tests) |
| 11 | code-reviewer | ✅ APPROVED after B1 (partition merge returned a partial map) + B2 (NTFS record 6 identity) + A1–A8 + N1–N5 follow-ups; suite 3,708/3,708 |
| 12 | security-auditor | ❌ **1 BLOCKING** → fixes were IN PROGRESS when this session ended (§4) → then re-audit |
| 13 | ext4 on Ubuntu VM (`tools/vm-seed/verify-linux-module.sh`, VM at 172.16.247.129 — was OFF) | ⏳ |
| 14 | NTFS on Windows VM (encrypted, needs the operator's password) | ⏳ |
| 15 | docs: `docs/MODULE-INTELLIGENCE-PASS.md` carving notes, `docs/CROSS-OS-PARITY-CHECKLIST.md` | ⏳ |
| 16 | commit + push to `main` (NO tag) | ⏳ after gate 12 passes |

## 4. In flight when the session ended — security-audit fixes

Both dev agents were STOPPED by the orchestrator at hand-off. Where each stopped: **Dev A** had just
written a test (likely the B1 shared-child refusal test) and was about to build and run it, so B1's code
change is probably in but unverified. **Dev B** was about to add a new test method (likely N2 slack) to the
ext4 real-fs test file, just before the carve-both-ways test. **Before relaunching, run
`dotnet build ForenSight.sln -c Release` and `git diff --stat` — an edit may be half-applied.** Check
whether each item below is already done (grep) before redoing it.

**Dev A (APFS / shared / carving):**
- **B1 BLOCKING** — `AllocationMap.Apfs.cs` `WalkFreeQueueNode` (~:357-412): depth-capped at 8 but no
  visited set, so index nodes sharing a child oid walk one leaf ~140^8 times; `fqRuns` grows unbounded →
  OutOfMemory kills the process (no report, no footprint) or an uncancellable hang. Reachable on EVERY carve
  (`CarvingModule` always calls `AllocationMap.Read` for the cluster size). Fix: `HashSet<long>` of visited
  oids → refuse on repeat (A12-style named reason); stop + refuse once `walked > sfqCount` or
  `runs.Count > MaxExtents`; cap total nodes visited (≤ dataBlocks). Test: synthetic 3-level shared-child
  tree must refuse fast (`!Recognised`, elapsed ≪ 1 s). (A visited set was being added — `grep -c visited`
  returned 5 at hand-off.)
- N1 `Apfs.cs:~226` chunk bound `addr + blockCount > nx.BlockCount` overflows → use
  `addr < 0 || blockCount <= 0 || addr > nx.BlockCount - blockCount`. Test.
- N2 (APFS part) container smaller than its partition/surface → add `[containerEnd, volumeEnd)` as a free
  extent, disclose in the label.
- N4 footprint states where the surface length came from (Stream.Length / Seek(End) / OS ioctl).
- N5 disclose reads recovered by `ReadChunkWithRetry`, unread tail bytes, and the cause when a mid-disk I/O
  error ends the surface early.
- N6 `ApfsRawDeviceCarveTests` / `ApfsRealDeviceTests`: detach EVERY `/dev/diskN` from each `hdiutil
  attach` in `finally`.
- N7 (pre-existing) `CarvingModule.cs:~306` opens an image-file target with a plain FileStream, not the
  `ReadOnlyOpen` / O_NOATIME helper → atime can change. Route image-file opens through `ReadOnlyOpen`;
  forensic-integrity test asserting atime unchanged.

**Dev B (ext4 / NTFS):**
- N2 volume slack: fs declaring itself smaller than its volume (resize2fs-shrunk ext4; NTFS TotalSectors <
  volumeLength) leaves the tail unscanned → add `[fsEnd, volumeOffset+volumeLength)` as a free extent +
  label.
- N3 `Ext4.cs:43-56`: refuse when `clustersPerGroup > blockSize * 8`.

Then **re-audit** (§6 brief 5), then commit.

## 5. Operator verification scripts (they were in the old session's scratchpad — recreate if needed)

The operator runs these with `sudo`; the orchestrator cannot sudo. `diskN` numbers change on replug —
check `diskutil apfs list` first (today: external container `disk5` on physical store `disk4s2`; internal
container `disk3`).

**V5 — real APFS map on real containers** (build the tests AS THE USER first:
`dotnet build tests/ForenSight.Tests -c Release`, so root creates no build files):

```bash
#!/bin/bash
REPO="/Users/priyanshu/Desktop/Forensic Tool/ForenSight"
HERE="$(cd "$(dirname "$0")" && pwd)"; OUT="$HERE/apfs-v5.out"; OWNER="${SUDO_USER:-$USER}"
{ for dev in /dev/rdisk5 /dev/rdisk3; do
    echo "================ $dev"
    FORENSIGHT_REAL_APFS_DEVICE=$dev dotnet test "$REPO/tests/ForenSight.Tests" -c Release --no-build \
      --results-directory "$HERE/v5-results" --filter "FullyQualifiedName~Apfs_map_on_the_real_host" \
      --logger "console;verbosity=detailed" 2>&1 | grep -vE "^\s*$|Microsoft \(R\)|Copyright"
  done
  diskutil apfs list | grep -E "Container disk|Not Allocated"; } 2>&1 | tee "$OUT"
chown -R "$OWNER" "$HERE" "$REPO/tests/ForenSight.Tests/bin" "$REPO/tests/ForenSight.Tests/obj" 2>/dev/null
chmod 644 "$OUT"
```

**Demo carve without sudo** (how the reports were made): `hdiutil create -size 300m -fs APFS -layout NONE
-volname CarveDemo demo.dmg`, attach (mounted), copy known files, delete half, detach, `hdiutil attach
-nomount demo.dmg`, find the container (`diskutil list | awk '/CarveDemo/{print $NF}' | sed 's/s[0-9]*$//'`),
then `dotnet run --project src/ForenSight.Cli -c Release --no-build -- scan --module crossplatform.carving
--target /dev/rdiskN --lab --carve-unallocated [--carve-free-space-only] --output reports/... --case-number
... --license dev-license/license.forensight`, and compare `shasum -a 256` of `carved/*` to the originals.
Detach afterwards. (A detached image FILE target also works, but a still-attached image is locked.)

## 6. Agents — paste-ready briefs to relaunch

Per the operator's standing workflow (memory `delegation-workflow`): planner = Fable 5 (use Opus if Fable is
out of credits — that happened today), code = `collector-dev`, then `test-engineer` → `code-reviewer` →
`security-auditor`; fixes go back to the dev who owns the file. Commit only after all gates pass
(memory `commit-on-feature-completion`: commit + push without asking, **no tag**).

Agents that existed this session (all gone now):
| Agent | Type | Did |
|---|---|---|
| Planner | gateway-researcher (Opus; Fable ran out of credits) | Wrote §4 of the plan, measured offsets on a real hdiutil image |
| **Dev A** | collector-dev | Step 0 (GPT, FreeRunBuilder, BitRuns, Caveat), APFS, DeviceLength, AlignedDeviceStream fix, PDF EOL, B1 partition fix, A1–A8, N1–N5; **was doing security B1/N1/N2/N4–N7** |
| **Dev B** | collector-dev | ext4 + NTFS maps, real-image tests (e2fsprogs, ntfsprogs), TotalSectors check, B2, A4; **was doing security N2/N3** |
| Test gate | test-engineer | passed |
| Reviewer | code-reviewer | approved |
| Auditor | security-auditor | 1 blocking + N1–N7 (§4) |

### Brief 1 — Dev A (collector-dev): finish security fixes, APFS/shared side
> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md, docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md
> (§1–§4), and docs/HANDOFF-SESSION-2026-09-29.md §2–§4. You are "Dev A". The security audit of the
> uncommitted allocation-map change set found one BLOCKING issue plus non-blocking items in your files
> (AllocationMap.cs, AllocationMap.Apfs.cs, AlignedDeviceStream.cs, DeviceLength.cs, CarvingModule.cs and
> the APFS tests). A previous agent was cut off mid-edit: FIRST run `dotnet build ForenSight.sln -c Release`
> and inspect `git diff` for half-applied edits, and check which items are already done. Then finish
> everything listed under "Dev A" in handoff §4 (B1 visited-set/early-stop/node-cap + fast-refusal test;
> N1; N2 APFS slack; N4; N5; N6; N7 ReadOnlyOpen for image targets + atime integrity test). Dev B may be
> editing AllocationMap.Ext4.cs/.Ntfs.cs concurrently — don't touch those; re-read shared files before each
> edit. Rules: C#/.NET 8, BinaryPrimitives, no new dependency, ONE-LINE code comments, collectors emit
> Severity=null, read-only on the target, fail open with a named reason. Real devices: `hdiutil attach
> -nomount` gives a user-owned /dev/rdiskN (no sudo) — detach in finally. Run affected tests + the full suite
> (`dotnet test tests/ForenSight.Tests -c Release`); known load flakes: FactStoreBatchInsertTests,
> ContainerLogRulesTests, LiveScanTailFollowTests, LevelDbFuzzTests, ThumbnailStageExifTests,
> WindowsArtifactsPhase1bTests (re-run alone before calling it a flake). Don't commit. Report files touched,
> tests, results.

### Brief 2 — Dev B (collector-dev): finish security fixes, ext4/NTFS side
> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md, docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md
> (§1–§4) and docs/HANDOFF-SESSION-2026-09-29.md §2–§4. You are "Dev B", owner of
> src/ForenSight.Modules/common/AllocationMap.Ext4.cs, AllocationMap.Ntfs.cs and their tests
> (AllocationMapExt4Tests, AllocationMapExt4RealFsTests, AllocationMapNtfsTests, AllocationMapNtfsRealFsTests).
> A previous agent was cut off mid-edit: check the build and `git diff` first. Finish the "Dev B" items in
> handoff §4: N2 volume slack ([fsEnd, volumeOffset+volumeLength) added as a free extent, disclosed in the
> label) for ext4 and NTFS; N3 refuse when clustersPerGroup > blockSize*8. Add synthetic tests; a real
> resize2fs-shrunk ext4 image if easy (e2fsprogs at /opt/homebrew/opt/e2fsprogs/sbin). Dev A edits other
> files concurrently — touch only yours; a build break outside your files is theirs (wait/retry). Same rules
> and flake list as Dev A. Don't commit. Report.

### Brief 3 — test-engineer (only if new tests are wanted after the fixes)
> Repo … Read CLAUDE.md and handoff §2–§4. Audit test coverage of the security fixes (APFS free-queue
> shared-child refusal, chunk overflow, slack extents, ReadOnlyOpen atime, footprint disclosures) and add
> what's missing; synthetic data only; real devices via `hdiutil attach -nomount`, detach in finally. Report
> production bugs, don't fix them. Run the full suite. Don't commit.

### Brief 4 — code-reviewer (optional quick pass on the security-fix diff)
> Repo … Read CLAUDE.md and handoff §2–§4. Review ONLY the security-fix changes (compare against the §4
> list): correctness, fail-open discipline (no Recognised partial map), overflow, over-engineering. Rank
> findings with file:line; say which are blocking. Don't edit or commit.

### Brief 5 — security-auditor: RE-AUDIT (required before commit)
> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md and docs/HANDOFF-SESSION-2026-09-29.md.
> You are re-auditing the uncommitted allocation-map change set (GPT/APFS/ext4/NTFS maps, DeviceLength
> ioctls, AlignedDeviceStream, PDF EOL, CarvingModule disclosures). The previous audit found BLOCKING B1 (APFS
> free-queue shared-child walk → OOM/hang on every carve) and non-blocking N1–N7 (handoff §4). Verify each
> fix in the CURRENT tree (don't trust summaries), then re-check the full checklist: read-only opens and
> GET-only ioctls; no atime/mtime/ctime change on image targets (N7); untrusted-input safety (unbounded
> allocation, overflow, loops/recursion, exceptions escaping, any path where hostile input yields a
> Recognised map that SHRINKS the scan); P/Invoke buffer sizes + darwin-arm64 padded overload gating; no new
> process spawning in production, argument arrays in tests; tests never touch real volumes and always
> detach; footprint completeness; no network/new deps/log files. Run the forensic-integrity + carving +
> AllocationMap + APFS + DeviceLength + AlignedDeviceStream + SignatureCarver tests. Verdict: PASS or
> blocking findings (file:line, scenario, fix). Don't edit or commit.

## 7. After the gates pass

1. Commit + push to `main` (no tag). Suggested message: `feat(carving): APFS, ext4 and NTFS allocation maps
   for --carve-free-space-only` — and mention the three raw-device bug fixes (device length, darwin-arm64
   ioctl ABI, 4Kn block probe) in the body. Exclude `reports/`.
2. Real-host gates: ext4 on the Ubuntu VM (`tools/vm-seed/verify-linux-module.sh crossplatform.carving`
   with `--carve-free-space-only` on a real ext4 partition; compare to `dumpe2fs -h`); NTFS on the Windows
   VM (compare to `fsutil volume diskfree` / `ntfsinfo`). Also re-check the elevated Linux file picker (§1).
3. Update `docs/MODULE-INTELLIGENCE-PASS.md` (carving notes) and `docs/CROSS-OS-PARITY-CHECKLIST.md`.
4. Housekeeping: `brew uninstall pkgconf` / `e2fsprogs` only if the operator wants the host clean (they are
   what makes the real-image tests run).
