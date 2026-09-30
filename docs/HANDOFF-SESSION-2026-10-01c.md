# Handoff — 2026-10-01c: carving overhaul, from the audit re-check to the real-host gate

Written for the next session, starting cold. Read these first:

- `CLAUDE.md`
- `docs/HANDOFF-SESSION-2026-10-01.md` §1–§2 (host access and the operator's carving standard)
- `docs/HANDOFF-SESSION-2026-10-01b.md` §1–§3b (operator decisions, deviations from chunks 1–2)
- `docs/PLAN-CARVING-PRECISION.md` §4 (the approved plan)

## 0. State: branch `carving-precision` (pushed; `main` untouched)

| Commit | What |
|---|---|
| `ae703e9` | Chunk 1: cluster-stride scan and 10 structural validators |
| `20abc6e` | Chunk 2: self-carve guard, relevance chain, dedupe, encrypted verdict, new schema |
| `d7841f6` | Chunk 3: rule 5 `MergeIntoCarves`, report view (`carved-files.js`), docs. The gzip rotated-log rule was **skipped** (measurement 1 not yet run). |
| `00168cc` | `ScanRunner.DropSystemNoise` deletes the `<output>/carved/` bodies of dropped `Recovered *` rows (operator decision: delete, don't orphan) |
| `b594191` | test-engineer added 23 tests. Code review and security audit ran at this commit. |
| `1adbcea` | Code-review fix round: all 15 findings plus cleanups. The ReadSpan unification was declined. |
| `91702f1` | Security-audit fix round: B1–B3, H1, M1–M5, L1–L5, none declined. **Full suite 3864/3864, npm 62/62.** |

The one test change in `91702f1` that wasn't part of the round: the `Gzip_bomb_is_capped_quickly` time limit went from 5 s to 30 s.
The test runs in about 1 s alone and about 12 s under full-suite parallel load.

What the audit round added, and the next session needs to know:

- **Pre-flight.** `CarvePreflight` is a delegate in Core. `ScanRunner` runs it before `Directory.CreateDirectory(output)` whenever the run includes carving, and a refusal throws `InvalidOperationException`. `CarvingModule.PreflightAsync` is wired identically in the CLI (`Program.cs`) and the GUI (`LiveScanViewModel.cs`).
- **Validator read budget.** The budget is 4× the swept length, with a 256 MiB floor. The test seams are `CarvingModule.ValidatorBudgetMultiplier` and `ValidatorBudgetFloorBytes`.
- **Target classification.** A target counts as an image only if it is a regular file, checked after canonicalisation. Any other target goes through the guard. Device nodes are detected with the block-device ioctl (`DeviceLength.IsBlockDevice`).
- **Bodies.** Bodies are written with `FileMode.CreateNew`. A name that is already taken becomes the drop reason "output name already existed".
- **Stopped runs.** Every stopped exit path goes through one tail: cancel, write failure, unexpected failure and budget stop. That tail publishes the coverage figure, the verdict, the per-format lines and the Carving Summary.
- **Content index.** `index.db` is now exported after the noise drop.

Known and accepted, not bugs:

- A whole-disk BitLocker sweep never reports "encrypted", because the EFI partition's boot logos validate first. This is plan §4.1 rule 6 as written.
- On Linux, NFS, FUSE and overlay outputs are over-refused.
- On Windows, a drive-letter surface is compared by drive letter and volume GUID, not by disk number.
- On Windows, a bus-type read that returns null is **allowed**. The agent could not confirm the struct offset (28), so it chose not to refuse. This is a stated ceiling that the real-host gate must check.
- `CarvedNameAnalyzer` looks only at each row's primary `offset`, not at `other_offsets`.

## 1. Operator decisions (don't re-litigate)

- Option B (the cluster-stride carver). The planner model is Opus.
- Test, review and audit have run once over the whole overhaul, and both fix rounds are committed.
- Orphaned bodies are deleted from `--output/carved`, and the deletion is disclosed.
- Commit and push each completed step to `carving-precision`. No tag, and no CI run until release.
- **The Windows laptop is available.** The Windows-only code is verified there at the real-host gate. It is NOT left unverified.

## 2. Remaining work, in order

1. **Audit re-check.** Run a short security-auditor pass over `1adbcea...91702f1` (brief in §3). Send anything partial or new to a fresh collector-dev with the diff and the findings. Then run the full suite, commit and push.
2. **Real-host gate** (plan §4). Nothing in the overhaul has passed it yet. The CLI runs on the real binary, elevated.
   - **Windows laptop:**
     - Carve `C:` with output on the T7. At least 95% of PNGs 256 px or smaller must be dropped. The 256² JPEG avatar and the 192² opaque PNG seeds must be kept.
     - Compare against the baseline `E:\ForenSight-devlen-carve\VERIFY-DEVLEN-20260930\` (6,641 facts). Check the counts of rows dropped as named system files, and check that their bodies were pruned.
     - Guard checks:
       - Output on `C:` must be refused as a whole run (the pre-flight).
       - A junction in the `--output` path, pointing at `C:`, must be refused (`WindowsFinalPath`).
       - A mounted VHD as output must be refused (`BusTypeOf`, offset 28). Check that the value is actually non-null.
       - `\\.\HarddiskVolumeN` and `GLOBALROOT` surfaces must be refused.
       - The accepted surface forms `\\.\C:`, `\\.\Volume{guid}` and `\\.\PhysicalDriveN` must be accepted.
   - **T7 APFS plus an exFAT USB:** create every seed first, then delete. Carve, and check the seeds come back (named, where NTFS allows) and that nothing noisy appears.
   - **Linux VM (ext4), output on `/dev/shm`:**
     - Measure gzip names (measurement 1). That decides the skipped rotated-log rule.
     - The guard must refuse: an output mount point with a space in its name, a symlinked `--output`, a loop-device output whose backing file is on the surface, and a tmpfs output when swap is on the surface. Check cloud-style `/dev/root` if one can be arranged.
     - A real block device spelled `//dev/...` must be guarded.
   - **Mac:**
     - The internal disk must report "encrypted" with 0 carves.
     - A DMG as output must be refused. Confirm diskutil really prints `Protocol: Disk Image`.
     - Output on the target must be refused.
   - **Report:** open `report.html` in a browser against a real `carved/` folder. The `<img>` grid has never been loaded.
3. Update `docs/MODULE-INTELLIGENCE-PASS.md` and `docs/CROSS-OS-PARITY-CHECKLIST.md`. Merge `carving-precision` into `main` and push. No tag.

## 3. Paste-ready briefs

**Security-auditor re-check:**
> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `carving-precision`. Read CLAUDE.md and
> docs/HANDOFF-SESSION-2026-10-01c.md. Audit `git diff 1adbcea...91702f1`, the fix round for the security audit you would
> have run at `b594191`. The findings were:
> - B1: device targets not spelled `/dev/...` skipped the guard.
> - B2: `FileMode.Create` followed planted symlinks.
> - B3: the guard ran only inside the module, after `--output` was created and after earlier bulk writes.
> - H1: validator work multiplied across cluster-aligned candidates.
> - M1: overlapping ZIP central-directory entries bypassed the bomb cap.
> - M2: the PNG row allocation reached about 1 GiB, and an OOM could lose buffered facts.
> - M3: a cancelled carve disclosed no coverage.
> - M4: output on a loop, DMG or VHD whose backing file is on the evidence disk.
> - M5: a Windows junction in the `--output` ancestry.
> - L1: gaps in the orphan-delete TOCTOU check and its disclosure.
> - L2: dangling rows in `index.db`.
> - L3: tmpfs output with swap on the surface.
> - L4: a partial ancestry walk past 64 nodes.
> - L5: overstated stride coverage, and a mislabelled macOS footprint line.
>
> For each ID, answer fixed, partial or not fixed, with file:line. Also flag any NEW write-to-target, footprint,
> fail-open or data-loss issue the fixes introduced, paying particular attention to:
> - the `CarvePreflight` delegate: is it wired identically in the CLI and the GUI, and does it fail closed?
> - the counting-stream budget
> - the per-candidate exception catch (does it swallow cancellation?)
> - `FileMode.CreateNew`
> - the Windows handle and bus-type code
>
> Do not edit anything.

**Collector-dev follow-up (only if the re-check finds anything):** use the same repo and read the same docs. Then give it
"Fix these re-check findings on top of `91702f1`: <paste the findings>. Add a regression test for each; follow the
one-line-comment rule; run targeted slices plus `npm test`; do not commit."
