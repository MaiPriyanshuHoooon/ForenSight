# Handoff — 2026-10-01c: carving overhaul, security-audit fix round

For the next session, starting cold. Read these first:

- `CLAUDE.md`
- `docs/HANDOFF-SESSION-2026-10-01.md` §1–§2 (access, and the operator's carving standard)
- `docs/HANDOFF-SESSION-2026-10-01b.md` §1–§3b (operator decisions, the chunk 1 and 2 deviations)
- `docs/PLAN-CARVING-PRECISION.md` §4 (the approved plan)

## 0. State — branch `carving-precision` (pushed; `main` untouched)

| Commit | What |
|---|---|
| `ae703e9` | chunk 1: cluster-stride scan + 10 structural validators |
| `20abc6e` | chunk 2: guard, relevance chain, dedupe, encrypted verdict, new schema |
| `d7841f6` | chunk 3: rule 5 `MergeIntoCarves`, report view (`carved-files.js`), docs. Gzip rotated-log rule SKIPPED because measurement 1 has not been run. |
| `00168cc` | `ScanRunner.DropSystemNoise` deletes the `<output>/carved/` bodies of dropped `Recovered *` rows. **Operator decision: delete, don't orphan.** |
| `b594191` | test-engineer: +23 tests. Full suite **3827/3827**, npm **62/62** (before the fix rounds). |
| `1adbcea` | code-review fix round: all 15 findings + cleanups. ReadSpan unification declined. Targeted tests only. |

**Uncommitted in the working tree at handoff:** the security-audit fix round, which collector-dev was part-way through
when this chat ended. It touches:

- `Cli/Program.cs`, `Core/ScanRunner.cs`, `Gui/ViewModels/LiveScanViewModel.cs` (the B3 pre-flight delegate)
- `DeviceLength`, `FormatStructure.*`, `SignatureCarver`, `StorageMediaProbe`, `CarveGuard`, `CarvingModule`, `MacDeletedCollector`
- tests, including the new `ForensicIntegrity/CarveAuditRoundTests.cs`

**Its completeness is unknown.** Diff it (`git diff`) against the §2 list below before doing anything else.

## 1. Operator decisions (don't re-litigate)

- Option B (cluster-stride carver). The planner model is Opus.
- Test → review → audit runs once over the whole overhaul, and has now run. The next step is fixes, then the full suite.
- Orphaned bodies are deleted from `--output/carved`, and each deletion is disclosed in the footprint.
- Commit and push each completed step to `carving-precision`. No tag, and no CI run until release (see memory: CI budget).

## 2. Remaining work, in order

1. **Finish the security-audit round.** Check the uncommitted diff against the brief in §3. Launch a fresh collector-dev with
   that brief, plus "some of this is already in the uncommitted tree — verify, complete, don't redo". Then run the
   **full suite** (`dotnet test tests/ForenSight.Tests -c Release`) and `npm test` in `src/report-template`, and commit and push.
2. **Re-check the blocking fixes.** Run a short security-auditor pass limited to B1–B3, H1 and M1–M5 on the new diff.
   The code-review fixes don't need a new review unless the audit round changed them.
3. **Real-host gate** (plan §4), which nothing in the overhaul has passed yet:
   - **T7 APFS + exFAT/USB:** create every seed file first, then delete them. Carve, check the seeds come back (named, where NTFS allows), and check nothing noisy appears.
   - **Laptop `C:`, with output on the T7:**
     - ≥95 % of PNGs 256 px or smaller are dropped.
     - A 256² JPEG avatar and a 192² opaque PNG seed are both kept.
     - Compare against the baseline `E:\ForenSight-devlen-carve\VERIFY-DEVLEN-20260930\` (6,641 facts).
     - Check the named-system-file drop counts and that the pruned bodies are gone.
   - **Linux VM ext4, with output on `/dev/shm`:** gzip-name measurement 1, which decides the skipped rotated-log rule. Also test a mount point with a space in its name, a symlinked `--output`, and a `/dev/root` root device.
   - **Mac internal disk:** reports "encrypted", with 0 carves.
   - **Output on the target:** refused on every OS, as a whole-run pre-flight refusal (B3).
   - **Report:** open `report.html` in a browser against a real `carved/` folder. The `<img>` grid has never been loaded.
4. Update `docs/MODULE-INTELLIGENCE-PASS.md` and `docs/CROSS-OS-PARITY-CHECKLIST.md`. Merge `carving-precision` into `main` and push. No tag.

Known and accepted, not bugs:

- A whole-disk BitLocker sweep never reports "encrypted", because its EFI boot logos validate first (plan §4.1 rule 6 as written).
- On Linux, NFS, FUSE and overlay outputs are over-refused.
- On Windows, a drive-letter surface is compared by letter or volume GUID, not by disk number.

## 3. Paste-ready brief — collector-dev, security-audit round

> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `carving-precision` (head `1adbcea`, plus an UNCOMMITTED
> partial attempt at this brief in the working tree — `git diff` first; verify, complete and fix it, don't redo what is
> correct). Read CLAUDE.md, docs/HANDOFF-SESSION-2026-10-01c.md, docs/PLAN-CARVING-PRECISION.md §4. Implement every
> finding below (the security audit, run at `b594191`). Rules: a regression test for every B/H/M item; one-line comments;
> collectors keep Severity = null; targeted test slices plus `npm test`; do not commit. Report files changed, test
> counts, and anything declined, with the reason.
>
> **BLOCKING**
> - **B1.** A device target not spelled `/dev/...` (`//dev/sda`, `/./dev/sda`, relative `dev/sda`, a symlink to a device)
>   skips the guard and is disclosed as an "image file" (`CarvingModule.cs` IsRawDevicePath / the File.Exists path).
>   Canonicalise first (GetFullPath + ResolveLinkTarget(returnFinalTarget:true)). Run the guard for every target that is
>   not a regular file (check the file type, not the prefix). Fix the footprint wording.
> - **B2.** The body write uses `FileMode.Create`, which follows a planted symlink and truncates stale files. Use
>   `FileMode.CreateNew`; on failure, drop the row with the disclosed reason "output name already existed".
> - **B3.** The guard lives inside the module, so ScanRunner has already created `--output/<case>`, and earlier
>   BulkOutput modules (RAM image, content extraction) have already written onto the evidence device. Run the carve
>   guard as a pre-flight in ScanRunner before `Directory.CreateDirectory(output)` whenever carving is selected against
>   a raw surface. Refuse the WHOLE run, fail closed. Core must not reference Modules, so pass a delegate (like
>   NoiseClassifierDelegate), wired identically in the CLI and the GUI. Keep the module-local check as defence in depth.
>
> **HIGH**
> - **H1.** Per-candidate work multiplies across cluster-aligned candidates: ZIP's EOCD FindAll (up to 200 MB),
>   7z's CRC (64 MB), GZIP stored-block chains (50 MB), JPEG APPn chains (30 MB), GIF (10 MB). Add a per-run budget of
>   bytes read by validators (e.g. 4× the surface or extent length). When it runs out, stop early and disclose the
>   counts. Add pre-checks: 7z's NextHeader first byte must be 0x01 or 0x17 before the CRC runs, and ZIP's EOCD search
>   is bounded by the local-header chain.
>
> **MEDIUM**
> - **M1.** ZIP overlapping central-directory entries bypass the bomb cap. Require LhOff strictly increasing and
>   non-overlapping, cap the total expanded size relative to the archive size, and apply the ratio check to small
>   entries too.
> - **M2.** PNG's `new byte[rowLen]` can allocate about 1 GiB. Stream rows through a fixed 64 KiB buffer. Survive
>   OutOfMemoryException and other unexpected exceptions per candidate without losing buffered facts.
> - **M3.** A cancelled or timed-out carve publishes no coverage, verdict, per-format lines or Carving Summary.
>   Record them in a `finally` on every exit path (cancel, write failure, budget stop).
> - **M4.** `--output` on a loop device, DMG, sparsebundle or VHD(X) whose backing file sits on the evidence disk
>   passes the guard.
>   - Linux: follow `loop/backing_file` and recurse.
>   - macOS: refuse disk-image devices ("cannot prove").
>   - Windows: refuse when the bus type is virtual.
> - **M5.** On Windows, a junction or symlink in the `--output` ancestry fails open. Resolve the volume through a
>   handle on the nearest existing ancestor (GetFinalPathNameByHandle / GetVolumeInformationByHandleW), before
>   anything is created.
>
> **LOW**
> - **L1.** Orphan delete: re-check the `carved` directory's LinkTarget right before each delete. Count missing and
>   still-referenced bodies correctly. List offset + sha256 per removed body in the footprint. Add a per-format
>   "removed after naming" line so found = Σ drops + kept still reconciles with facts.json and carved/.
> - **L2.** `index.db` is exported before DropSystemNoise, so it keeps dangling carve rows. Export after the drop (check
>   what depends on the order), or remove those rows.
> - **L3.** tmpfs is allowed unconditionally. If `/proc/swaps` shows swap on the surface device, refuse.
> - **L4.** The ancestry walk returns a partial set past 64 nodes. Refuse when that cap is hit.
> - **L5.** The stride footprint line overstates coverage: extents whose length isn't a stride multiple fall back to
>   512 B steps, so say so. Relabel the macOS ResolvePathAsync "APFS recovery: target" footprint line for the guard caller.

**Short security-auditor re-check brief (after that round is committed):**
> Audit `git diff 1adbcea...HEAD` on `carving-precision` against the findings list in docs/HANDOFF-SESSION-2026-10-01c.md
> §3. For each ID, answer fixed / partial / not fixed, with file:line. Flag any new footprint, write-to-target or
> fail-open issue the fixes introduced. Do not edit.
